// Copyright (c) 2026 The Maza developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/license/mit/.

#include <node/maza_hive_beekeeper.h>

#include <bitcoin-build-config.h> // IWYU pragma: keep

#ifdef ENABLE_WALLET

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <common/messages.h>
#include <consensus/maza_hive_bee_selection.h>
#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_beekeeper.h>
#include <consensus/maza_hive_challenge.h>
#include <consensus/maza_hive_proof_decode.h>
#include <consensus/maza_hive_solver.h>
#include <consensus/maza_hive_sma.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/miner.h>
#include <node/types.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>
#include <validation.h>
#include <wallet/wallet.h>
#include <wallet/context.h>

#include <cassert>
#include <memory>
#include <stdexcept>
#include <utility>

namespace node {
void InstallBeeKeeperWakeCallbacks(wallet::WalletContext& context)
{
    if (!context.chain) return;
    // The bee target is the parent-derived compact nBits, which lives only
    // behind ChainstateManager, so the winning-bee scan runs in this
    // node-owned continuation before the internal wallet processing call.
    if (node::NodeContext* node_context{context.chain->context()};
        node_context && node_context->chainman && node_context->mempool) {
        for (const auto& wallet : wallet::GetWallets(context)) {
            wallet->SetBeeKeeperWakeCallback([wallet, node_context](const wallet::CWallet::BeeKeeperAttempt& attempt) {
                bool new_block{false};
                BlockValidationState state;
                const auto* tip{node_context->chainman->ActiveChainstate().m_chain.Tip()};
                uint32_t bee_nonce{0};
                bool processed{false};
                if (tip) {
                    if (const auto solution{maza::SolveHiveBees(
                            attempt.deterministic_challenge,
                            {{attempt.bct_txid, attempt.window_offset, attempt.window_count}},
                            tip->nBits)}) {
                        bee_nonce = solution->bee;
                        processed = wallet->ProcessHiveBlock(
                            *node_context->chainman, node_context->mempool.get(),
                            attempt.honey_destination, bee_nonce, attempt.bct_height,
                            attempt.community_contribution, attempt.bct_txid,
                            attempt.deterministic_challenge, &new_block, &state);
                    } else {
                        LogInfo("Maza BeeKeeper wake found no winning bee at tip %d\n", tip->nHeight);
                    }
                }
                LogInfo("Maza BeeKeeper wake processed wallet=%s processed=%d new_block=%d state=%s\n",
                        wallet->GetName(), processed, new_block, state.ToString());
            });
        }
    }
}
} // namespace node
#endif // ENABLE_WALLET

#ifdef ENABLE_WALLET

namespace wallet {
// ---------------------------------------------------------------------------
// CWallet BeeKeeper entry points that need node internals. Defined here (node
// library) so the wallet library stays linkable by the offline bitcoin-wallet
// tool; see node/maza_hive_beekeeper.h for the rationale.
// ---------------------------------------------------------------------------

std::unique_ptr<node::CBlockTemplate> CWallet::CreateHiveBlockTemplate(
    Chainstate& chainstate, const CTxMemPool* mempool,
    const CTxDestination& honey_destination, uint32_t bee_nonce, uint32_t bct_height,
    bool community_contribution, std::string_view bct_txid,
    std::string_view deterministic_challenge) const
{
    const auto& hive{chainstate.m_chainman.GetParams().GetConsensus().maza.hive_gate};
    const int tip_height{chainstate.m_chain.Tip() ? chainstate.m_chain.Tip()->nHeight : -1};
    const auto* tip{chainstate.m_chain.Tip()};
    if (!tip) throw std::runtime_error("Hive template requires a chain tip");
    if (bct_height > static_cast<uint32_t>(tip_height) ||
        tip_height - static_cast<int>(bct_height) < hive.bee_gestation_blocks) {
        throw std::runtime_error("Hive BCT has not reached its block-count gestation period");
    }
    const auto expected_challenge{maza::HiveChallenge(*tip)};
    if (!expected_challenge || *expected_challenge != deterministic_challenge) {
        throw std::runtime_error("Hive challenge does not match the active chain tip");
    }
    // BeeKeeper owns deterministic bee selection.  Do not rely on an RPC caller to guess a
    // passing nonce: the legacy gate hashes the active challenge, canonical BCT
    // id, and decimal bee index against the parent compact target.
    const uint32_t hive_bits{maza::GetNextHiveWorkRequiredSMA(
        tip, maza::HiveSmaParams{UintToArith256(hive.hive_sma_pow_limit),
                                 chainstate.m_chainman.GetParams().GetConsensus().maza.hive_nonce_marker,
                                 hive.hive_sma_window,
                                 hive.hive_sma_spacing},
        chainstate.m_chainman.GetParams().GetConsensus().maza.hive_activation_height)};
    uint32_t solved_nonce{bee_nonce};
    bool bee_selection_pass{false};
    for (uint64_t candidate{bee_nonce}; candidate <= std::numeric_limits<uint32_t>::max(); ++candidate) {
        if (maza::BeeSelectionPass(maza::BeeSelectionHash(std::string{deterministic_challenge},
                                                std::string{bct_txid}, static_cast<uint32_t>(candidate)),
                              hive_bits)) {
            solved_nonce = static_cast<uint32_t>(candidate);
            bee_selection_pass = true;
            break;
        }
    }
    if (!bee_selection_pass) throw std::runtime_error("Hive BeeKeeper could not find a valid bee in the selection window");
    // Bind BeeKeeper template construction to an actual wallet-held BCT.
    // A syntactically valid txid alone must never authorize a Hive template.
    const auto txid{Txid::FromHex(bct_txid)};
    if (!txid) throw std::runtime_error("Hive BCT transaction id is invalid");
    LOCK(cs_wallet);
    const auto wallet_tx{mapWallet.find(*txid)};
    if (wallet_tx == mapWallet.end()) throw std::runtime_error("Hive BCT transaction is not in this wallet");
    // A wallet-local or mempool transaction is not a matured BCT.  Require the
    // transaction to be in the active chain before the BeeKeeper can assemble
    // a Hive block; the height-age check above is not sufficient on its own.
    if (GetTxDepthInMainChain(wallet_tx->second) <= 0) {
        throw std::runtime_error("Hive BCT transaction is not confirmed in the active chain");
    }
    const auto* confirmed{std::get_if<TxStateConfirmed>(&wallet_tx->second.m_state)};
    if (!confirmed || confirmed->confirmed_block_height != static_cast<int>(bct_height)) {
        throw std::runtime_error("Hive BCT height does not match its wallet confirmation");
    }
    CScript creation_script{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
    // Do not let a dust-sized or otherwise economically impossible output
    // reach BeeKeeper.  The legacy createbees path prices every bee above the
    // configured floor; keeping the same floor at this wallet-owned seam
    // prevents a caller from bypassing that funding requirement by supplying
    // a hand-crafted transaction.
    const size_t bct_outputs{static_cast<size_t>(std::count_if(wallet_tx->second.GetTx()->vout.begin(),
                                           wallet_tx->second.GetTx()->vout.end(),
                                           [&](const CTxOut& output) {
                                               return maza::BctHoneyScript(output.scriptPubKey, creation_script) &&
                                                      output.nValue >= hive.bee_min_cost;
                                           }))};
    if (bct_outputs == 0) {
        throw std::runtime_error("Hive BCT transaction has no wallet-owned BCT output");
    }
    if (bct_outputs != 1) {
        // Do not silently choose one output from an ambiguous BCT transaction.
        throw std::runtime_error("Hive BCT transaction has multiple wallet-owned BCT outputs");
    }
    // The persisted BCT envelope is authoritative for the honey destination.
    // Reconstructing the payout from a caller-supplied destination can produce
    // a structurally valid but consensus-invalid coinbase when the wallet's
    // BCT was created with an explicit honey address.  Keep the requested
    // destination as an ownership check, then use the exact stored suffix for
    // the wallet-owned template.
    const CTxOut* bct_output{nullptr};
    for (const auto& output : wallet_tx->second.GetTx()->vout) {
        if (maza::BctHoneyScript(output.scriptPubKey, creation_script) &&
            output.nValue >= hive.bee_min_cost) {
            bct_output = &output;
            break;
        }
    }
    if (!bct_output) throw std::runtime_error("Hive BCT output disappeared during wallet lookup");
    const auto stored_honey{maza::BctHoneyScript(bct_output->scriptPubKey, creation_script)};
    CTxDestination persisted_honey_destination;
    if (!stored_honey ||
        !ExtractDestination(CScript(stored_honey->begin(), stored_honey->end()),
                            persisted_honey_destination) ||
        !IsMine(persisted_honey_destination)) {
        throw std::runtime_error("Hive BCT honey is not a wallet-owned destination");
    }
    const auto requested_payout{GetHivePayoutScript(honey_destination)};
    if (!stored_honey || !requested_payout ||
        CScript(stored_honey->begin(), stored_honey->end()) != *requested_payout) {
        throw std::runtime_error("Hive BCT honey does not match the wallet payout destination");
    }
    const auto scripts{CreateHiveMiningScripts(
        honey_destination, solved_nonce, bct_height, community_contribution,
        bct_txid, deterministic_challenge)};
    if (!scripts) return nullptr;
    if (scripts->second != CScript(stored_honey->begin(), stored_honey->end())) {
        throw std::runtime_error("Hive wallet payout differs from the persisted BCT honey");
    }
    node::BlockAssembler assembler{chainstate, mempool, node::BlockCreateOptions{}};
    auto block_template{assembler.CreateNewBlock(scripts->first, scripts->second)};
    // BlockAssembler leaves the merkle root for external mining callers to
    // finalize. BeeKeeper owns the complete block internally, so finalize it
    // before returning across the wallet/node boundary.
    block_template->block.hashMerkleRoot = BlockMerkleRoot(block_template->block);
    return block_template;
}

bool CWallet::ProcessHiveBlock(
    ChainstateManager& chainman, const CTxMemPool* mempool,
    const CTxDestination& honey_destination, uint32_t bee_nonce, uint32_t bct_height,
    bool community_contribution, std::string_view bct_txid,
    std::string_view deterministic_challenge, bool* new_block,
    BlockValidationState* validation_state) const
{
    // BeeKeeper is an internal wallet worker: every invocation must begin with
    // a deterministic result, including when template construction fails before
    // the node processing path is reached.
    if (new_block) *new_block = false;
    if (validation_state) *validation_state = BlockValidationState{};
    // Keep the wallet-owned lifecycle contract in front of template creation:
    // only a complete, mature-BCT attempt payload may reach internal
    // ProcessHiveBlock.  The wake worker supplies the chain-derived challenge
    // and BCT selection; this guard also protects direct internal callers from
    // bypassing the same BeeKeeper gate.
    const auto* tip{chainman.ActiveChainstate().m_chain.Tip()};
    maza::BeeKeeperWakeState::GateInput gates;
    gates.initial_download = false;
    gates.chain_connected = tip != nullptr;
    gates.wallet_available = true;
    gates.wallet_unlocked = !IsLocked();
    gates.mature_bct_available = tip != nullptr;
    gates.tip_height = tip ? tip->nHeight : -1;
    gates.bct_height = static_cast<int>(bct_height);
    if (!maza::BeeKeeperWakeState::BuildAttempt(gates, bct_txid, deterministic_challenge)) {
        if (validation_state) validation_state->Error(strprintf(
            "BeeKeeper lifecycle gate rejected: tip=%d bct_height=%u txid_len=%zu challenge_len=%zu",
            gates.tip_height, bct_height, bct_txid.size(), deterministic_challenge.size()));
        WalletLogPrintf("Wallet BeeKeeper Hive attempt rejected by lifecycle gate\n");
        return false;
    }
    try {
        auto block_template{CreateHiveBlockTemplate(chainman.ActiveChainstate(), mempool,
                                                    honey_destination, bee_nonce, bct_height,
                                                    community_contribution, bct_txid,
                                                    deterministic_challenge)};
        if (!block_template) return false;
        BlockValidationState internal_state;
        const bool processed{node::ProcessHiveBlock(chainman, *block_template, new_block, &internal_state)};
        if (validation_state) *validation_state = internal_state;
        if (!processed) {
            WalletLogPrintf("Wallet BeeKeeper Hive block rejected by internal validation: %s\n",
                            internal_state.ToString());
        }
        return processed;
    } catch (const std::exception& exception) {
        // Wallet-owned callers receive a failed processing result rather than
        // an exception for an invalid or immature BeeKeeper request.
        WalletLogPrintf("Wallet BeeKeeper Hive block processing failed: %s\n", exception.what());
        return false;
    }
}
} // namespace wallet

#endif // ENABLE_WALLET

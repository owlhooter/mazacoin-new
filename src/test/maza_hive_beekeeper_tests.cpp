// Distributed under the MIT software license, see COPYING.
#include <consensus/maza_hive_beekeeper.h>
#include <uint256.h>

#include <iostream>

int main()
{
    int failures{0};
    const auto check = [&](const char* name, bool ok) {
        std::cout << name << ": " << (ok ? "PASS" : "FAIL") << '\n';
        failures += !ok;
    };

    maza::BeeKeeperWakeState state;
    const uint256 tip_a{uint8_t{1}};
    const uint256 tip_b{uint8_t{2}};
    check("first tip wakes worker", state.ShouldAttempt(tip_a, 100));
    check("same tip is not retried", !state.ShouldAttempt(tip_a, 100));
    check("height change is a new notification", state.ShouldAttempt(tip_a, 101));
    check("hash change is a new notification", state.ShouldAttempt(tip_b, 102));
    check("invalid tip is ignored", !state.ShouldAttempt(uint256{}, 103));
    state.Reset();
    check("reset permits current tip again", state.ShouldAttempt(tip_b, 102));

    maza::BeeKeeperWakeState::GateInput gates;
    check("IBD blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_INITIAL_DOWNLOAD);
    gates.initial_download = false;
    check("disconnected chain blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_CHAIN);
    gates.chain_connected = true;
    check("missing wallet blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_WALLET);
    gates.wallet_available = true;
    gates.wallet_unlocked = true;
    gates.tip_height = 200;
    gates.bct_height = 161;
    check("missing mature BCT blocks attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::WAIT_MATURE_BCT);
    gates.mature_bct_available = true;
    check("mature wallet BCT permits attempt", maza::BeeKeeperWakeState::EvaluateGates(gates) ==
          maza::BeeKeeperWakeState::GateResult::READY);
    check("ready BCT with challenge permits wallet attempt",
          maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    check("two-hash ancestry challenge permits wallet attempt",
          maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    check("partial ancestry hash is rejected",
          !maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
              "0123456789abcdef"));
    check("short BCT id cannot reach wallet attempt",
          !maza::BeeKeeperWakeState::CanAttempt(gates, "deadbeef", "abcdef"));
    check("non-hex BCT id cannot reach wallet attempt",
          !maza::BeeKeeperWakeState::CanAttempt(gates, std::string(64, 'z'),
                                                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    check("non-hex challenge cannot reach wallet attempt",
          !maza::BeeKeeperWakeState::CanAttempt(gates,
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              std::string(64, 'z')));
    const auto payload{maza::BeeKeeperWakeState::BuildAttempt(
        gates, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")};
    check("ready gate builds wallet solver payload", payload && payload->bct_height == 161);
    check("immature gate cannot build wallet solver payload",
          !maza::BeeKeeperWakeState::BuildAttempt(
              maza::BeeKeeperWakeState::GateInput{false, true, true, true, false, 887603, 887572},
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    return failures;
}

// Distributed under the MIT software license, see COPYING.
#include <crypto/sha256.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>

#include <cstdio>
#include <initializer_list>
#include <vector>

// Compile the same vectors against either interpreter. Numeric opcode bytes
// are intentional: the historical Hive marker is not a BASE/v0 spend opcode.
int main()
{
    int failures{0};
    const auto check = [&](const char* label, std::initializer_list<unsigned char> bytes, bool nulldummy,
                           ScriptError base_error, ScriptError witness_error) {
        const CScript script{bytes.begin(), bytes.end()};
        for (bool wrapped : {false, true}) {
            auto flags = SCRIPT_VERIFY_NONE | SCRIPT_VERIFY_P2SH;
            if (nulldummy) flags |= SCRIPT_VERIFY_NULLDUMMY;
            CScriptWitness witness;
            CScript output = script;
            if (wrapped) {
                flags |= SCRIPT_VERIFY_WITNESS;
                witness.stack.emplace_back(script.begin(), script.end());
                std::vector<unsigned char> digest(32);
                CSHA256{}.Write(script.data(), script.size()).Finalize(digest.data());
                output = CScript{} << OP_0 << digest;
            }
            ScriptError error{};
            const bool ok = VerifyScript({}, output, wrapped ? &witness : nullptr, flags, BaseSignatureChecker{}, &error);
            const auto expected = wrapped ? witness_error : base_error;
            std::printf("%s %s %s\n", label, wrapped ? "v0" : "BASE", ok ? "accept" : "reject");
            if (ok != (expected == SCRIPT_ERR_OK) || error != expected) {
                std::fprintf(stderr, "%s: got %d, expected %d\n", label, int(error), int(expected));
                ++failures;
            }
        }
    };
    for (const unsigned char opcode : {0xbe, 0xba}) {
        check(opcode == 0xbe ? "bee" : "ba", {opcode}, false, SCRIPT_ERR_BAD_OPCODE, SCRIPT_ERR_BAD_OPCODE);
        check(opcode == 0xbe ? "skipped-bee" : "skipped-ba", {0, OP_IF, opcode, OP_ENDIF, OP_1}, false, SCRIPT_ERR_OK, SCRIPT_ERR_OK);
    }
    check("skipped-cat", {0, OP_IF, OP_CAT, OP_ENDIF, OP_1}, false, SCRIPT_ERR_DISABLED_OPCODE, SCRIPT_ERR_DISABLED_OPCODE);
#ifdef MAZA_SCRIPT_LEGACY_ORACLE
    constexpr auto empty_if = SCRIPT_ERR_UNBALANCED_CONDITIONAL;
    constexpr auto extra_stack = SCRIPT_ERR_EVAL_FALSE;
#else
    constexpr auto empty_if = SCRIPT_ERR_INVALID_STACK_OPERATION;
    constexpr auto extra_stack = SCRIPT_ERR_CLEANSTACK;
#endif
    check("empty-if", {OP_IF, OP_ENDIF, OP_1}, false, empty_if, empty_if);
    check("extra-stack", {OP_1, OP_1}, false, SCRIPT_ERR_OK, extra_stack);
    check("empty-dummy", {0, 0, 0, OP_CHECKMULTISIG}, true, SCRIPT_ERR_OK, SCRIPT_ERR_OK);
    check("unchecked-dummy", {OP_1, 0, 0, OP_CHECKMULTISIG}, false, SCRIPT_ERR_OK, SCRIPT_ERR_OK);
    check("nonempty-dummy", {OP_1, 0, 0, OP_CHECKMULTISIG}, true, SCRIPT_ERR_SIG_NULLDUMMY, SCRIPT_ERR_SIG_NULLDUMMY);
    return failures != 0;
}

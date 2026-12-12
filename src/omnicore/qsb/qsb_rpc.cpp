/**
 * @file qsb_rpc.cpp
 *
 * RPC commands for Quantum-Safe Bitcoin (QSB) pool integration.
 */

#include <omnicore/qsb/qsb_wallet.h>
#include <omnicore/qsb/qsb_spend_builder.h>
#include <omnicore/qsb/qsb_pregen_pool.h>

#include <chainparams.h>
#include <consensus/consensus.h>
#include <core_io.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/standard.h>
#include <txdb.h>
#include <uint256.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/rpcwallet.h>
#include <wallet/wallet.h>

#include <optional.h>

#include <boost/variant/get.hpp>
#include <univalue.h>

#ifdef ENABLE_WALLET

/**
 * Returns the QSB pool status.
 */
static UniValue qsbpoolstatus(const JSONRPCRequest& request)
{
    std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    CWallet* const pwallet = wallet.get();

    RPCHelpMan{"qsbpoolstatus",
        "\nReturns the Quantum-Safe Bitcoin pool status.\n"
        "\nShows how many ready QSB outputs are available in the pre-generation pool.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "ready", "Number of ready QSB outputs in pool"},
                {RPCResult::Type::NUM, "target", "Target pool size"},
                {RPCResult::Type::BOOL, "running", "Whether the pool worker is running"},
                {RPCResult::Type::OBJ, "config", "Pool configuration",
                {
                    {RPCResult::Type::NUM, "max_size", "Maximum pool size"},
                    {RPCResult::Type::NUM, "min_size", "Minimum pool size before refill"},
                    {RPCResult::Type::NUM, "hors_num_keys", "Number of HORS keys per output"},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("qsbpoolstatus", "")
            + HelpExampleRpc("qsbpoolstatus", "")
        }
    }.Check(request);

    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    int ready_count = 0;
    int target_count = 0;
    bool is_running = false;

    pwallet->GetQSBPoolStatus(ready_count, target_count, is_running);

    UniValue result(UniValue::VOBJ);
    result.pushKV("ready", ready_count);
    result.pushKV("target", target_count);
    result.pushKV("running", is_running);

    UniValue config(UniValue::VOBJ);
    config.pushKV("max_size", QSBWallet::DEFAULT_MAX_POOL_SIZE);
    config.pushKV("min_size", QSBWallet::DEFAULT_MIN_POOL_SIZE);
    config.pushKV("hors_num_keys", QSBWallet::DEFAULT_HORS_NUM_KEYS);
    result.pushKV("config", config);

    return result;
}

/**
 * Creates a new QSB address from the pool.
 */
static UniValue createqsbaddress(const JSONRPCRequest& request)
{
    std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    CWallet* const pwallet = wallet.get();

    RPCHelpMan{"createqsbaddress",
        "\nCreates a new Quantum-Safe Bitcoin address from the pre-generation pool.\n"
        "\nThe address is derived from HORS commitments and uses the production\n"
        "QSB script assembly (Config A: n=150, t_signed=8 with bonus selections).\n"
        "\nScript size is approximately 9,650 bytes for Config A.\n",
        {
            {"config", RPCArg::Type::STR, RPCArg::Optional::OMITTED_NAMED_ARG, "QSB config name (default: \"Config_A\")", "Config_A"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "The QSB address (Bech32 encoded: qs1... for mainnet, qst1... for testnet, qsrt1... for regtest)"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "The raw scriptPubKey (hex, ~9650 bytes for Config A)"},
                {RPCResult::Type::STR, "status", "Address creation status (\"ready\" or \"generating\")"},
                {RPCResult::Type::NUM, "pool_ready", "Number of ready outputs remaining in pool"},
                {RPCResult::Type::NUM, "script_size", "Size of assembled script in bytes"},
            }
        },
        RPCExamples{
            HelpExampleCli("createqsbaddress", "")
            + HelpExampleCli("createqsbaddress", "\"Config_A\"")
            + HelpExampleRpc("createqsbaddress", "")
            + HelpExampleRpc("createqsbaddress", "\"Config_A\"")
        }
    }.Check(request);

    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    // Ensure wallet is unlocked for key operations
    EnsureWalletIsUnlocked(pwallet);

    // Check if pool is running
    int ready_count = 0;
    int target_count = 0;
    bool is_running = false;
    pwallet->GetQSBPoolStatus(ready_count, target_count, is_running);

    if (!is_running) {
        throw JSONRPCError(RPC_MISC_ERROR, "QSB pool not initialized. The pool starts automatically when wallet loads. Try again in a few seconds.");
    }

    if (ready_count == 0) {
        throw JSONRPCError(RPC_MISC_ERROR, "QSB pool is empty. The background worker is still generating addresses (usually 1-5 seconds). Try again shortly.");
    }

    // Acquire ready output from pool
    uint160 qsbId;
    CScript scriptPubKey;

    if (!pwallet->CreateQSBAddress(qsbId, scriptPubKey)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Failed to create QSB address. Pool may be exhausted. Try again in a few moments.");
    }

    // Encode the QSB ID as a Bech32 address
    // QSBHash is a CTxDestination subtype that encodes to qs1... / qst1... / qsrt1...
    QSBHash qsbHash(qsbId);
    std::string address = EncodeDestination(qsbHash);

    UniValue result(UniValue::VOBJ);
    result.pushKV("address", address);
    result.pushKV("scriptPubKey", HexStr(scriptPubKey));
    result.pushKV("status", "ready");
    result.pushKV("pool_ready", ready_count - 1);  // One was just consumed
    result.pushKV("script_size", static_cast<int>(scriptPubKey.size()));

    return result;
}

/**
 * Creates a QSB spending transaction.
 *
 * Constructs a spending transaction for a QSB-locked UTXO, using:
 *   - EC recovery (secp256k1 ECDSA key recovery from sighash + known sigs)
 *   - FindAndDelete for correct sighash computation
 *   - Witness stack construction matching Avihu’s Python reference
 *   - Optional Omni OP_RETURN payload
 */
static UniValue createqsbspend(const JSONRPCRequest& request)
{
    std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    CWallet* const pwallet = wallet.get();

    RPCHelpMan{"createqsbspend",
        "\nCreates a spending transaction for a QSB-locked UTXO.\n"
        "\nRequires that the QSB material has been stored for this outpoint\n"
        "(automatically stored when createqsbaddress is used).\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The txid of the QSB UTXO"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The vout index of the QSB UTXO"},
            {"destination", RPCArg::Type::STR, RPCArg::Optional::NO, "The destination address"},
            {"locktime", RPCArg::Type::NUM, RPCArg::Optional::NO, "nLockTime from GPU pinning search"},
            {"round1_indices", RPCArg::Type::ARR, RPCArg::Optional::NO, "Selected HORS indices for round 1",
                {{"index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "A HORS index"}}},
            {"round2_indices", RPCArg::Type::ARR, RPCArg::Optional::NO, "Selected HORS indices for round 2",
                {{"index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "A HORS index"}}},
            {"omni_payload", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Optional Omni OP_RETURN payload (hex)"},
            {"helper_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Explicit helper UTXO txid (Config A input 0). Omit to auto-select from wallet"},
            {"helper_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED_NAMED_ARG, "Helper UTXO vout index (required if helper_txid is set)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "txid", "The transaction id"},
                {RPCResult::Type::STR_HEX, "rawtx", "The raw transaction hex"},
                {RPCResult::Type::NUM, "size", "Transaction size in bytes"},
                {RPCResult::Type::STR, "status", "success"},
            }
        },
        RPCExamples{
            HelpExampleCli("createqsbspend",
                "\"abc123...\" 0 \"" + EXAMPLE_ADDRESS[0] + "\" 700000 "
                "\"[0,1,2,3,4,5,6,7,8]\" \"[0,1,2,3,4,5,6,7]\"")
        }
    }.Check(request);

    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
    }

    EnsureWalletIsUnlocked(pwallet);

    // Parse outpoint
    uint256 txid = ParseHashV(request.params[0], "txid");
    int vout = request.params[1].get_int();
    COutPoint outpoint(txid, vout);

    // Parse destination address to script
    CTxDestination dest = DecodeDestination(request.params[2].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid destination address");
    }
    CScript destScript = GetScriptForDestination(dest);

    // Parse locktime
    uint32_t locktime = static_cast<uint32_t>(request.params[3].get_int64());

    // Parse round indices
    std::vector<int> r1_indices, r2_indices;
    const UniValue& r1_arr = request.params[4].get_array();
    for (unsigned int i = 0; i < r1_arr.size(); i++) {
        r1_indices.push_back(r1_arr[i].get_int());
    }
    const UniValue& r2_arr = request.params[5].get_array();
    for (unsigned int i = 0; i < r2_arr.size(); i++) {
        r2_indices.push_back(r2_arr[i].get_int());
    }

    // Parse optional Omni payload
    std::vector<unsigned char> omniPayload;
    if (!request.params[6].isNull()) {
        omniPayload = ParseHexV(request.params[6], "omni_payload");
    }

    // Build the spend transaction
    CMutableTransaction tx;
    std::string error;

    // Helper-UTXO selection runs against the wallet's live UTXO set, so build
    // the interfaces::Wallet handle the same way the omni_funded_send RPCs do.
    std::unique_ptr<interfaces::Wallet> qsbIWallet = interfaces::MakeWallet(wallet);

    // Optional explicit helper outpoint (params 7/8: helper_txid, helper_vout)
    Optional<COutPoint> helperOutpoint;
    if (request.params.size() > 7 && !request.params[7].isNull()) {
        if (request.params.size() <= 8 || request.params[8].isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_txid provided without helper_vout");
        }
        uint256 helperTxid = ParseHashV(request.params[7], "helper_txid");
        int helperVout = request.params[8].get_int();
        if (helperVout < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_vout must be >= 0");
        }
        helperOutpoint = COutPoint(helperTxid, (uint32_t)helperVout);
    }

    if (!pwallet->CreateQSBSpendTx(qsbIWallet.get(), outpoint, destScript, omniPayload,
                                    locktime, r1_indices, r2_indices, tx, error,
                                    helperOutpoint)) {
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }

    CTransaction finalTx(tx);

    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", finalTx.GetHash().ToString());
    result.pushKV("rawtx", EncodeHexTx(finalTx));
    result.pushKV("size", (int)::GetSerializeSize(finalTx, PROTOCOL_VERSION));
    result.pushKV("status", "success");
    return result;
}

/**
 * Decode a QSB address string to its QSB ID (Hash160 of commitments).
 */
static bool DecodeQSBId(const std::string& addr_str, uint160& qsbId, std::string& error)
{
    CTxDestination dest = DecodeDestination(addr_str);
    if (!IsValidDestination(dest)) {
        error = "Invalid address";
        return false;
    }
    const QSBHash* qsb = boost::get<QSBHash>(&dest);
    if (qsb == nullptr) {
        error = "Address is not a QSB address (expected qs1/qst1/qsrt1)";
        return false;
    }
    qsbId = static_cast<uint160>(*qsb);
    return true;
}

/**
 * fundqsbaddress — fund a QSB address with a full-script output.
 *
 * QSB addresses cannot be funded via sendtoaddress: the wallet cannot
 * reconstruct the ~9.7 KB bare script from the 20-byte QSB ID alone
 * (GetScriptForDestination returns empty for QSBHash). This RPC performs
 * coin selection, builds the output from the pending material's script,
 * broadcasts, and registers the funding outpoint so createqsbspend can
 * find the material.
 */
static UniValue fundqsbaddress(const JSONRPCRequest& request)
{
    std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    CWallet* const pwallet = wallet.get();

    RPCHelpMan{"fundqsbaddress",
        "\nFunds a Quantum-Safe Bitcoin address with a full bare-script output.\n"
        "\nCoin selection, change output, and fee estimation are handled by the\n"
        "wallet. The funding outpoint is registered automatically so that\n"
        "createqsbspend can spend the UTXO.\n",
        {
            {"qsb_id", RPCArg::Type::STR, RPCArg::Optional::NO, "The QSB address (qs1/qst1/qsrt1...) to fund"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Amount to spend in " + CURRENCY_UNIT},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "txid", "The funding transaction id"},
                {RPCResult::Type::NUM, "vout", "The output index carrying the QSB script"},
                {RPCResult::Type::STR_HEX, "script_size", "Assembled script size in bytes"},
                {RPCResult::Type::STR, "status", "success"},
            }
        },
        RPCExamples{
            HelpExampleCli("fundqsbaddress", "qsrt1... 10.0")
            + HelpExampleRpc("fundqsbaddress", "\"qsrt1...\", 10.0")
        }
    }.Check(request);

    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    EnsureWalletIsUnlocked(pwallet);

    uint160 qsbId;
    std::string decodeError;
    if (!DecodeQSBId(request.params[0].get_str(), qsbId, decodeError)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, decodeError);
    }

    CAmount nAmount = AmountFromValue(request.params[1]);
    if (nAmount <= 0) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for fund");
    }

    // Peek at the pending material WITHOUT consuming it yet — the take is
    // destructive, so any failure between take and successful broadcast
    // would permanently lose the material (address un-fundable).
    QSBScriptMaterial material;
    CScript qsbScript;
    {
        // Non-destructive existence probe via the wallet wrapper.
        QSBScriptMaterial probe_material;
        CScript probe_script;
        if (!pwallet->PeekQSBPendingMaterial(qsbId, probe_material, probe_script)) {
            throw JSONRPCError(RPC_MISC_ERROR,
                "No pending QSB material for this address. Call createqsbaddress first "
                "(pending material exists only between createqsbaddress and a successful fund). ");
        }
        material = probe_material;
        qsbScript = probe_script;
    }

    // Build and broadcast the funding transaction with the FULL script output.
    auto locked_chain = pwallet->chain().lock();
    CAmount curBalance = pwallet->GetBalance(0, false).m_mine_trusted;
    if (nAmount > curBalance) {
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
    }

    std::vector<CRecipient> vecSend;
    // Subtract fee from the QSB output to avoid needing change logic here;
    // the QSB output carries the full-script spend commitment.
    CRecipient recipient = {qsbScript, nAmount, /*fSubtractFeeFromAmount=*/true};
    vecSend.push_back(recipient);

    CTransactionRef txRef;
    CAmount nFeeRequired = 0;
    int nChangePosRet = -1;
    std::string strError;
    CCoinControl coin_control;
    if (!pwallet->CreateTransaction(*locked_chain, vecSend, txRef, nFeeRequired,
                                     nChangePosRet, strError, coin_control)) {
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }

    // Find the QSB output index (the full-script output).
    int qsb_vout = -1;
    for (size_t i = 0; i < txRef->vout.size(); ++i) {
        if (txRef->vout[i].scriptPubKey == qsbScript) {
            qsb_vout = static_cast<int>(i);
            break;
        }
    }
    if (qsb_vout < 0) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Internal error: QSB output missing from funding tx");
    }

    pwallet->CommitTransaction(txRef, {} /* mapValue */, {} /* orderForm */);

    // NOW consume the pending entry (destructive) and store it against the
    // ACTUAL funding outpoint. Every failure path above leaves the pending
    // material intact — the address stays fundable after a failed attempt.
    if (!pwallet->TakeQSBPendingMaterial(qsbId, material, qsbScript)) {
        throw JSONRPCError(RPC_MISC_ERROR,
            "Pending QSB material vanished during funding (concurrent fund attempt?)");
    }
    const uint256 fundingTxid = txRef->GetHash();
    pwallet->StoreQSBMaterial(COutPoint(fundingTxid, (uint32_t)qsb_vout),
                              material, QSBConfig::ConfigA(), qsbScript,
                              txRef->vout[qsb_vout].nValue);

    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", fundingTxid.ToString());
    result.pushKV("vout", qsb_vout);
    result.pushKV("script_size", (int)qsbScript.size());
    result.pushKV("status", "success");
    return result;
}

/**
 * registerqsbfunding — bridge the funding outpoint for an already-broadcast
 * funding transaction (SOP-041 §6 gotcha 5: the estimate→broadcast outpoint
 * can drift). Moves pending material keyed by QSB ID to the given outpoint.
 */
static UniValue registerqsbfunding(const JSONRPCRequest& request)
{
    std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    CWallet* const pwallet = wallet.get();

    RPCHelpMan{"registerqsbfunding",
        "\nRegisters the actual funding outpoint for a QSB address whose pending\n"
        "material was created via createqsbaddress. Use when the funding tx was\n"
        "built/broadcast outside fundqsbaddress.\n",
        {
            {"qsb_id", RPCArg::Type::STR, RPCArg::Optional::NO, "The QSB address whose material to register"},
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The funding transaction id"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output index carrying the QSB script"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "status", "\"registered\" on success"},
                {RPCResult::Type::STR_HEX, "outpoint", "The registered outpoint (txid:vout)"},
            }
        },
        RPCExamples{
            HelpExampleCli("registerqsbfunding", "qsrt1... \"<txid>\" 1")
            + HelpExampleRpc("registerqsbfunding", "\"qsrt1...\", \"<txid>\", 1")
        }
    }.Check(request);

    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    EnsureWalletIsUnlocked(pwallet);

    uint160 qsbId;
    std::string decodeError;
    if (!DecodeQSBId(request.params[0].get_str(), qsbId, decodeError)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, decodeError);
    }

    uint256 txid = ParseHashV(request.params[1], "txid");
    int vout = request.params[2].get_int();
    if (vout < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must be non-negative");
    }

    // Look up the funded amount from chain state for material store metadata.
    // GetTransaction requires the tx in the mempool/chain (or -txindex); a
    // miss must fail LOUDLY — storing amount=0 would corrupt the spend's
    // fee logic later.
    CTransactionRef txRef;
    const Consensus::Params& consensusParams = Params().GetConsensus();
    uint256 hashBlock;
    if (!GetTransaction(txid, txRef, consensusParams, hashBlock)
        || vout >= (int)txRef->vout.size()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
            "Funding txid not found in mempool/chain (enable -txindex for non-mempool lookups), "
            "or vout out of range for this transaction");
    }
    CAmount amount = txRef->vout[vout].nValue;

    // Security hardening: the registered outpoint must actually carry the
    // pending material's QSB script — otherwise a caller could register an
    // unrelated outpoint and create an unspendable "spend" later.
    {
        QSBScriptMaterial probe_material;
        CScript probe_script;
        if (pwallet->PeekQSBPendingMaterial(qsbId, probe_material, probe_script)
            && txRef->vout[vout].scriptPubKey != probe_script) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                "Funding outpoint scriptPubKey does not match the pending QSB material");
        }
    }

    if (!pwallet->RegisterQSBFunding(qsbId, COutPoint(txid, (uint32_t)vout), amount)) {
        throw JSONRPCError(RPC_MISC_ERROR,
            "No pending QSB material for this address. "
            "Pending material exists only between createqsbaddress and registration.");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("status", "registered");
    result.pushKV("outpoint", txid.ToString() + ":" + std::to_string(vout));
    return result;
}

// Register QSB RPC commands
static const CRPCCommand commands[] =
{ //  category              name                actor               argNames
  //  -------------------  ------------------  ------------------  ----------
    { "qsb",               "qsbpoolstatus",    &qsbpoolstatus,     {} },
    { "qsb",               "createqsbaddress", &createqsbaddress,  {"config"} },
    { "qsb",               "fundqsbaddress",   &fundqsbaddress,    {"qsb_id", "amount"} },
    { "qsb",               "registerqsbfunding", &registerqsbfunding, {"qsb_id", "txid", "vout"} },
    { "qsb",               "createqsbspend",   &createqsbspend,    {"txid", "vout", "destination", "locktime", "round1_indices", "round2_indices", "omni_payload"} },
};

void RegisterQSBRPCCommands(CRPCTable &tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}

#endif // ENABLE_WALLET

// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { PackedUserOperation } from "../src/interfaces/IEntryPoint.sol";
import { IPQVerifier } from "../src/interfaces/IPQVerifier.sol";
import { PQAccount } from "../src/PQAccount.sol";
import { PQAccountFactory } from "../src/PQAccountFactory.sol";
import { Addresses } from "./Addresses.sol";
import { console } from "forge-std/Script.sol";
import { LibClone } from "solady/utils/LibClone.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Op
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A holder's operations, in steps around the signer, so that the secret key
  never meets forge. `prepare` builds an operation of the account and writes
  it to `OP_FILE` with the 36-byte message the key signs, the operation's hash
  and four zero bytes; `pqsa sign` signs that message, and the signature joins
  the file. The signed file is then anyone's to submit: its signature binds
  the operation and not who submits it or who is repaid. `relay` submits any
  number of such files, the holder's own or anyone else's, in one
  `handleOps`, from an ordinary address that pays the gas and is repaid by the
  accounts. An operation of an account not yet deployed carries the
  `initCode` that creates it. `prepareDirect` and `directCalldata` are the
  holder's own path instead: a direct execution, `executeSigned`, submitted
  by the relay chain's head to the account itself. The relay chain's
  transactions are signed by `signTx`, at each address's confirmed nonce, and
  published by the caller; forge broadcasts only for a relayer outside the
  chain.

  The account is `ACCOUNT` when the environment names one, and otherwise the
  account the factory gives `PQ_PUBLIC_KEY` and the verifier: after a rotation
  the key no longer gives the account's address, so `ACCOUNT` must name it.
  `PQ_PUBLIC_KEY` is the 36 bytes `pqsa pubkey` prints, and nothing else is
  accepted: a key whose words carried stray bytes would give an account no
  signature can ever move.

  @custom:date December 10th, 2026.
*/
contract Op is
  Addresses {

  /// The account an operation needs created has no key to be created from.
  error NoAccount ();

  /**
    `PQ_PUBLIC_KEY` is not a 36-byte leanSPHINCS public key.

    @param length Its length in bytes.
  */
  error MalformedPublicKey (
    uint256 length
  );

  /// No operation given to `relay` may be relayed.
  error NothingToRelay ();

  /// The vault's operation that funds the relay chain's next address may not be relayed.
  error FundingRefused ();

  /**
    The submitter holds too little to send the relay's transaction.

    @param submitter The submitter.
    @param need What it must hold.
  */
  error Underfunded (
    address submitter,
    uint256 need
  );

  /// The bytes of a leanSPHINCS signature.
  uint256 internal constant SIGNATURE_LENGTH = 5646;

  /**
    Logs whether the verifier and the factory are deployed and genuine here.
    Reverts with `Squatted` if one holds other code.
  */
  function contracts () external {
    console.log("contracts", contractsDeployed() ? "verified" : "not deployed");
  }

  /**
    Logs the account of `PQ_PUBLIC_KEY`, whether it is deployed, and whether the
    contracts it depends on are deployed and genuine here. Reverts if they or
    the account hold other code than they should.
  */
  function account () external {
    address _account = _resolve();
    bool _genuine = contractsDeployed();
    if (_account.code.length > 0) {
      checkAccount(_account);
    }
    console.log("account", _account);
    console.log("deployed", _account.code.length > 0);
    console.log("contracts", _genuine ? "verified" : "not deployed");
    if (!_genuine) {
      console.log(
        "WARNING: the contracts are not deployed on this chain. Do not fund the account here until they are."
      );
    }

    if (vm.envOr("ACCOUNT_VERIFIER", VERIFIER) != VERIFIER) {
      console.log(
        "WARNING: the account names a verifier other than the canonical one, which is not checked."
      );
    }
  }

  /**
    Builds an operation making `CALL_DATA` on the account, writes it to
    `OP_FILE`, and logs the hash the key signs and what the account must hold to
    pay for it.
  */
  function prepare () external {
    address _account = _resolve();
    if (!contractsDeployed()) {
      revert NotDeployed("LeanSphincs or PQAccountFactory");
    }
    bool _create = _account.code.length == 0;
    if (!_create) {
      checkAccount(_account);
    }
    PackedUserOperation memory _op;
    _op.sender = _account;
    // `NONCE_KEY` 1 is the relay chain's funding, apart from the holder's own.
    _op.nonce =
      ENTRY_POINT.getNonce(_account, uint192(vm.envOr("NONCE_KEY", uint256(0))));
    _op.callData = vm.envBytes("CALL_DATA");
    uint256 _fund = _funding(_op, _account);
    if (_create) {
      if (vm.envOr("ACCOUNT", address(0)) != address(0)) {
        revert NoAccount();
      }
      (bytes32 _seed, bytes32 _root) = _publicKey();
      _op.initCode = abi.encodePacked(
        FACTORY,
        abi.encodeCall(
          PQAccountFactory.createAccount, (_verifier(), _seed, _root)
        )
      );
    }

    // Gas: creation costs a clone and its storage on top of a verification.
    uint256 _verification =
      vm.envOr(
        "VERIFICATION_GAS", _create ? uint256(400_000) : uint256(250_000)
      );
    uint256 _call = vm.envOr("CALL_GAS", uint256(300_000));
    uint256 _preVerification =
      vm.envOr(
        "PRE_VERIFICATION_GAS",
        21_000 + 16 * (
          SIGNATURE_LENGTH + _op.callData.length + _op.initCode.length + 1024
        )
      );
    uint256 _priority = vm.envOr("MAX_PRIORITY_FEE", uint256(0.1 gwei));
    uint256 _maxFee = vm.envOr("MAX_FEE", 2 * block.basefee + _priority);
    _op.accountGasLimits = bytes32(_verification << 128 | _call);
    _op.preVerificationGas = _preVerification;
    _op.gasFees = bytes32(_priority << 128 | _maxFee);
    bytes32 _hash = ENTRY_POINT.getUserOpHash(_op);
    string memory _o = "op";
    vm.serializeAddress(_o, "sender", _op.sender);
    vm.serializeUint(_o, "nonce", _op.nonce);
    vm.serializeBytes(_o, "initCode", _op.initCode);
    vm.serializeBytes(_o, "callData", _op.callData);
    vm.serializeBytes32(_o, "accountGasLimits", _op.accountGasLimits);
    vm.serializeUint(_o, "preVerificationGas", _op.preVerificationGas);
    vm.serializeBytes32(_o, "gasFees", _op.gasFees);
    vm.serializeUint(_o, "chainId", block.chainid);
    vm.serializeBytes(_o, "message", abi.encodePacked(_hash, bytes4(0)));
    string memory _json = vm.serializeBytes32(_o, "userOpHash", _hash);
    vm.writeJson(_json, vm.envString("OP_FILE"));
    uint256 _prefund = (_verification + _call + _preVerification) * _maxFee;
    uint256 _holds = _account.balance + ENTRY_POINT.balanceOf(_account);
    console.log("account", _account);
    console.log("create", _create);
    console.log("prefund", _prefund);
    console.log("holds", _holds);
    if (_fund != 0) {
      console.log("funds", vm.toString(vm.envAddress("FUND_TO")), _fund);
    }
    if (_holds < _prefund + _fund) {
      console.log(
        "WARNING: the account holds less than the operation's prefund; send it ether first."
      );
    }
    console.log("userOpHash", vm.toString(_hash));
    console.log("message", vm.toString(abi.encodePacked(_hash, bytes4(0))));
  }

  /**
    Builds a direct execution of the account, `executeSigned`, and writes it
    to `OP_FILE` with the 36-byte message the key signs: `directDigest` and
    four zero bytes. Its calls are `CALL_DATA`, a call on the account: an
    `execute` or `executeBatch` is unpacked into its calls, and anything else
    becomes a call of the account on itself. When `FUND_TO` is set, a last
    call pays it `FUND_VALUE`: the relay chain's next address. `DIRECT_SUBMITTER`
    is the only address allowed to submit it, or zero for any. The account
    must be deployed and genuine.
  */
  function prepareDirect () external {
    address _account = _resolve();
    if (!contractsDeployed()) {
      revert NotDeployed("LeanSphincs or PQAccountFactory");
    }
    checkAccount(_account);
    PQAccount.Call[] memory _own = _unpack(_account, vm.envBytes("CALL_DATA"));
    address _fundTo = vm.envOr("FUND_TO", address(0));
    uint256 _fund = _fundTo == address(0) ? 0 : vm.envUint("FUND_VALUE");
    PQAccount.Call[] memory _calls =
      new PQAccount.Call[](_own.length + (_fundTo == address(0) ? 0 : 1));
    for (uint256 i = 0; i < _own.length; ++i) {
      _calls[i] = _own[i];
    }
    if (_fundTo != address(0)) {
      _calls[_own.length] = PQAccount.Call(_fundTo, _fund, "");
    }
    address _submitter = vm.envOr("DIRECT_SUBMITTER", address(0));
    PQAccount _vault = PQAccount(payable(_account));
    uint256 _nonce = _vault.directNonce();
    bytes32 _digest = _vault.directDigest(_calls, _nonce, _submitter);
    string memory _o = "direct";
    vm.serializeAddress(_o, "account", _account);
    vm.serializeBytes(_o, "calls", abi.encode(_calls));
    vm.serializeAddress(_o, "submitter", _submitter);
    vm.serializeUint(_o, "nonce", _nonce);
    vm.serializeUint(_o, "chainId", block.chainid);
    vm.serializeBytes(_o, "message", abi.encodePacked(_digest, bytes4(0)));
    string memory _json = vm.serializeBytes32(_o, "digest", _digest);
    vm.writeJson(_json, vm.envString("OP_FILE"));
    uint256 _spends = _fund;
    for (uint256 i = 0; i < _own.length; ++i) {
      _spends += _own[i].value;
    }
    console.log("account", _account);
    console.log("direct nonce", _nonce);
    if (_fund != 0) {
      console.log("funds", vm.toString(_fundTo), _fund);
    }
    if (_account.balance < _spends) {
      console.log(
        "WARNING: the account holds less than its calls send; send it ether first."
      );
    }
    console.log("digest", vm.toString(_digest));
    console.log("message", vm.toString(abi.encodePacked(_digest, bytes4(0))));
  }

  /**
    Logs the calldata of the signed direct execution in `OP_FILE`, for the node
    to estimate its gas.
  */
  function directCalldata () external view {
    (
      address _account,
      PQAccount.Call[] memory _calls,
      address _submitter,
      bytes memory _signature
    ) = _readDirect(vm.readFile(vm.envString("OP_FILE")));
    _account;
    console.log(
      "calldata",
      vm.toString(
        abi.encodeCall(
          PQAccount.executeSigned, (_calls, _submitter, _signature)
        )
      )
    );
  }

  /**
    A direct execution's file: the account, its calls, its submitter and its
    signature.

    @param _json The file's contents.

    @return _account The account.
    @return _calls The calls.
    @return _submitter The only address allowed to submit, or zero.
    @return _signature The signature.
  */
  function _readDirect (
    string memory _json
  ) private pure returns (
    address _account,
    PQAccount.Call[] memory _calls,
    address _submitter,
    bytes memory _signature
  ) {
    _account = vm.parseJsonAddress(_json, ".account");
    _calls =
      abi.decode(vm.parseJsonBytes(_json, ".calls"), (PQAccount.Call[]));
    _submitter = vm.parseJsonAddress(_json, ".submitter");
    _signature = vm.parseJsonBytes(_json, ".signature");
  }

  /**
    A call on the account as the calls `executeSigned` makes: an `execute`
    as its one call, an `executeBatch` as its calls, anything else as one call
    of the account on itself, and nothing as no call.

    @param _account The account.
    @param _data The call's calldata.

    @return _ The calls.
  */
  function _unpack (
    address _account,
    bytes memory _data
  ) private pure returns (PQAccount.Call[] memory) {
    if (_data.length < 4) {
      return new PQAccount.Call[](0);
    }
    // The first four bytes are the selector; `_data` holds at least them.
    // forge-lint: disable-next-line(unsafe-typecast)
    bytes4 _selector = bytes4(_data);
    bytes memory _arguments = new bytes(_data.length - 4);
    for (uint256 i = 0; i < _arguments.length; ++i) {
      _arguments[i] = _data[i + 4];
    }
    if (_selector == PQAccount.execute.selector) {
      (address _target, uint256 _value, bytes memory _inner) =
        abi.decode(_arguments, (address, uint256, bytes));
      PQAccount.Call[] memory _one = new PQAccount.Call[](1);
      _one[0] = PQAccount.Call(_target, _value, _inner);
      return _one;
    }
    if (_selector == PQAccount.executeBatch.selector) {
      return abi.decode(_arguments, (PQAccount.Call[]));
    }
    PQAccount.Call[] memory _self = new PQAccount.Call[](1);
    _self[0] = PQAccount.Call(_account, 0, _data);
    return _self;
  }

  /**
    Relays signed operations, of any holder, in one `handleOps`. `OP_FILES`
    names their files, separated by commas, each an operation as `prepare`
    writes it with its signature added as `signature`. A file is untrusted:
    the operation's hash is computed here, never read from it.

    An operation is dropped, and the rest go on, unless it is for this chain;
    its account is a genuine clone answering to the canonical verifier (or
    `ACCOUNT_VERIFIER`, or any verifier if the account is `RELAY_OWN`, the
    holder's own), or its `initCode` creates exactly such an account at its
    sender; it pays at least `RELAY_TIP` over the base fee; its
    `preVerificationGas` covers its calldata; and it passes `handleOps` here,
    alone and after the operations kept before it. One operation that fails
    on chain reverts the whole batch, and the relayer pays for the revert;
    these checks keep that to a race, someone landing the same nonce first.

    The relayer is a chain of ordinary addresses when `RELAY_HEAD` names its
    head, the first whose nonce is zero. The head submits; it holds a fixed sum,
    paid it by the vault `RELAY_VAULT`, the relaying holder's own account,
    which is repaid every operation's gas. One operation of the vault in the
    batch pays the next address the same fixed sum, so that no address of the
    chain ever holds more. `FUNDING_FILE`, when set, is that operation: it is
    added after the others, and only if at least one of them is kept. The call
    is then written to `TX_DATA_FILE` for `pqsa-relay` to sign and send, and
    to follow with returning what the head has left to the vault. Otherwise the
    relayer is `SUBMITTER_PRIVATE_KEY`, or whatever forge was told to sign with
    and `SUBMITTER`, repaid itself.
  */
  function relay () external {
    string[] memory _files = vm.split(vm.envString("OP_FILES"), ",");
    (uint256 _key, address _submitter, address _beneficiary) = _relayer();
    uint256 _tip = vm.envUint("RELAY_TIP");

    // What each operation must pay a unit of gas, with room for one block's rise.
    uint256 _price = block.basefee * 9 / 8 + _tip;
    PackedUserOperation[] memory _kept =
      new PackedUserOperation[](_files.length);
    uint256 _count;
    uint256 _gas;
    uint256 _bytes;
    uint256 _state = vm.snapshotState();
    for (uint256 i = 0; i < _files.length; ++i) {
      (bool _keep, PackedUserOperation memory _op) =
        _consider(_files[i], _submitter, _beneficiary, _tip, _price);
      if (!_keep) {
        continue;
      }
      _kept[_count++] = _op;
      _gas += _gasFor(_op);
      _bytes += _op.signature.length + _op.callData.length
        + _op.initCode.length + 512;
    }
    if (_count == 0) {
      revert NothingToRelay();
    }
    string memory _fundingFile = vm.envOr("FUNDING_FILE", string(""));
    if (bytes(_fundingFile).length != 0) {
      (bool _keep, PackedUserOperation memory _op) =
        _consider(_fundingFile, _submitter, _beneficiary, _tip, _price);
      if (!_keep) {
        revert FundingRefused();
      }
      PackedUserOperation[] memory _grown =
        new PackedUserOperation[](_count + 1);
      for (uint256 i = 0; i < _count; ++i) {
        _grown[i] = _kept[i];
      }
      _kept = _grown;
      _kept[_count++] = _op;
      _gas += _gasFor(_op);
      _bytes += _op.signature.length + _op.callData.length
        + _op.initCode.length + 512;
    }
    vm.revertToState(_state);
    PackedUserOperation[] memory _ops = new PackedUserOperation[](_count);
    for (uint256 i = 0; i < _count; ++i) {
      _ops[i] = _kept[i];
    }

    console.log("submitter", vm.toString(_submitter));
    console.log("beneficiary", vm.toString(_beneficiary));

    /*
      The relay chain signs its own transaction (`signTx`), so here the call
      is only written out, with the operations' declared gas.
    */
    if (vm.envOr("RELAY_HEAD", address(0)) != address(0)) {
      _writeRelay(_ops, _beneficiary, _gas);
      return;
    }

    /*
      A transaction is refused unless its sender holds its gas limit at its
      maximum fee; forge pads its estimate by up to a third.
    */
    uint256 _need =
      (_gas + 21_000 + 16 * _bytes) * 4 / 3 * vm.envUint("RELAY_MAX_FEE");
    if (_submitter.balance < _need) {
      revert Underfunded(_submitter, _need);
    }
    if (_key != 0) {
      vm.startBroadcast(_key);
    } else {
      vm.startBroadcast();
    }

    /*
      The EntryPoint refuses a transaction whose gas does not cover the
      operations' declared limits (AA95), whatever they would actually use.
    */
    ENTRY_POINT.handleOps{ gas: _gas }(_ops, payable(_beneficiary));
    vm.stopBroadcast();
  }

  /**
    Writes a relay's `handleOps` call to `TX_DATA_FILE`, for the relay chain
    to sign, and logs the operations' declared gas and the EntryPoint.

    @param _ops The operations.
    @param _beneficiary The address repaid.
    @param _gas The operations' declared gas.
  */
  function _writeRelay (
    PackedUserOperation[] memory _ops,
    address _beneficiary,
    uint256 _gas
  ) private {
    console.log("declared", _gas);
    console.log("to", vm.toString(address(ENTRY_POINT)));
    vm.writeFile(vm.envString("TX_DATA_FILE"), vm.toString(abi.encodeCall(
      ENTRY_POINT.handleOps, (_ops, payable(_beneficiary))
    )));
  }

  /**
    When `FUND_TO` names the relay chain's next address, makes an operation's
    call pay it `FUND_VALUE` as well: alone if the call is empty, and
    otherwise in an `executeBatch` after the call, which the account makes on
    itself.

    @param _op The operation, its call already set.
    @param _account The account.

    @return _ The sum paid, or zero.
  */
  function _funding (
    PackedUserOperation memory _op,
    address _account
  ) private view returns (uint256) {
    address _fundTo = vm.envOr("FUND_TO", address(0));
    if (_fundTo == address(0)) {
      return 0;
    }
    uint256 _fund = vm.envUint("FUND_VALUE");
    if (_op.callData.length == 0) {
      _op.callData =
        abi.encodeCall(PQAccount.execute, (_fundTo, _fund, ""));
    } else {
      PQAccount.Call[] memory _calls = new PQAccount.Call[](2);
      _calls[0] = PQAccount.Call(_account, 0, _op.callData);
      _calls[1] = PQAccount.Call(_fundTo, _fund, "");
      _op.callData = abi.encodeCall(PQAccount.executeBatch, (_calls));
    }
    return _fund;
  }

  /**
    Reads one file given to `relay` and decides whether its operation is
    relayed: it passes `_refusal`, then `handleOps` here, after the operations
    kept before it. Logs the decision.

    @param _file The file.
    @param _submitter The address that submits.
    @param _beneficiary The address repaid.
    @param _tip What the relayer pays over the base fee.
    @param _price The least the operation must pay a unit of gas.

    @return _keep Whether the operation is relayed.
    @return _op The operation.
  */
  function _consider (
    string memory _file,
    address _submitter,
    address _beneficiary,
    uint256 _tip,
    uint256 _price
  ) private returns (bool _keep, PackedUserOperation memory _op) {
    uint256 _chainId;
    (_op, _chainId) = _read(vm.readFile(_file));
    string memory _reason = _refusal(_op, _chainId, _tip, _price);
    if (bytes(_reason).length == 0) {
      PackedUserOperation[] memory _one = new PackedUserOperation[](1);
      _one[0] = _op;
      vm.prank(_submitter, _submitter);
      try ENTRY_POINT.handleOps{ gas: _gasFor(_op) }(
        _one, payable(_beneficiary)
      ) {
      } catch (bytes memory _error) {
        _reason = string.concat("fails here: ", vm.toString(_error));
      }
    }
    if (bytes(_reason).length != 0) {
      console.log("drop", _file, _reason);
      return (false, _op);
    }
    console.log(
      "relay", vm.toString(ENTRY_POINT.getUserOpHash(_op)),
      vm.toString(_op.sender)
    );
    return (true, _op);
  }

  /**
    Why an operation is not relayed, or nothing if it may be.

    @param _op The operation.
    @param _chainId The chain its file names.
    @param _tip What the relayer pays over the base fee.
    @param _price The least the operation must pay a unit of gas.

    @return _ The reason, or the empty string.
  */
  function _refusal (
    PackedUserOperation memory _op,
    uint256 _chainId,
    uint256 _tip,
    uint256 _price
  ) private view returns (string memory) {
    if (_chainId != block.chainid) {
      return "another chain's";
    }
    if (_op.signature.length != SIGNATURE_LENGTH) {
      return "no leanSPHINCS signature";
    }
    if (_op.sender.code.length > 0) {
      if (!isAccount(_op.sender)) {
        return "not an account of this factory";
      }
      if (
        _op.sender != vm.envOr("RELAY_OWN", address(0))
          && !_trusted(address(PQAccount(payable(_op.sender)).verifier()))
      ) {
        return "an account of another verifier";
      }
    } else if (!_creates(_op)) {
      return "creates no account of this factory";
    }
    uint256 _fees = uint256(_op.gasFees);
    if (_fees >> 128 < _tip || _fees & type(uint128).max < _price) {
      return "pays too little";
    }
    if (
      _op.preVerificationGas
        < 16 * (
          _op.signature.length + _op.callData.length + _op.initCode.length
            + 1024
        )
    ) {
      return "preVerificationGas below its calldata";
    }
    return "";
  }

  /**
    Whether an operation's `initCode` is exactly the factory's
    `createAccount` with a trusted verifier and a public key of clean words,
    for the account at its sender.

    @param _op The operation.

    @return _ Whether it is.
  */
  function _creates (
    PackedUserOperation memory _op
  ) private view returns (bool) {
    bytes memory _init = _op.initCode;
    if (_init.length != 20 + 4 + 96) {
      return false;
    }
    address _factory;
    bytes4 _selector;
    bytes32 _seed;
    bytes32 _root;
    uint256 _verifierRaw;
    assembly {
      _factory := shr(96, mload(add(_init, 0x20)))
      _selector := and(mload(add(_init, 0x34)), shl(224, 0xffffffff))
      _verifierRaw := mload(add(_init, 0x38))
      _seed := mload(add(_init, 0x58))
      _root := mload(add(_init, 0x78))
    }
    // Truncation is caught below: the word's high 96 bits must be zero.
    // forge-lint: disable-next-line(unsafe-typecast)
    address _verifierWord = address(uint160(_verifierRaw));
    bytes32 _mask = bytes32(uint256(type(uint112).max));
    return _factory == FACTORY
      && _selector == PQAccountFactory.createAccount.selector
      && _verifierRaw >> 160 == 0
      && _trusted(_verifierWord)
      && _seed & _mask == 0
      && _root & _mask == 0
      && PQAccountFactory(FACTORY).getAddress(
        IPQVerifier(_verifierWord), _seed, _root
      ) == _op.sender;
  }

  /**
    Whether a verifier is the canonical one, or `ACCOUNT_VERIFIER`.

    @param _candidate The verifier.

    @return _ Whether it is trusted.
  */
  function _trusted (
    address _candidate
  ) private view returns (bool) {
    return _candidate == VERIFIER
      || _candidate == vm.envOr("ACCOUNT_VERIFIER", VERIFIER);
  }

  /**
    An operation and the chain named in its file.

    @param _json The file's contents.

    @return _op The operation, its signature included.
    @return _chainId The chain.
  */
  function _read (
    string memory _json
  ) private pure returns (PackedUserOperation memory _op, uint256 _chainId) {
    _op.sender = vm.parseJsonAddress(_json, ".sender");
    _op.nonce = vm.parseJsonUint(_json, ".nonce");
    _op.initCode = vm.parseJsonBytes(_json, ".initCode");
    _op.callData = vm.parseJsonBytes(_json, ".callData");
    _op.accountGasLimits = vm.parseJsonBytes32(_json, ".accountGasLimits");
    _op.preVerificationGas = vm.parseJsonUint(_json, ".preVerificationGas");
    _op.gasFees = vm.parseJsonBytes32(_json, ".gasFees");
    _op.signature = vm.parseJsonBytes(_json, ".signature");
    _chainId = vm.parseJsonUint(_json, ".chainId");
  }

  /**
    The relayer's key, the address that submits, and the address repaid. The
    key is zero when forge signs with wallet flags, and for the relay chain,
    whose head `RELAY_HEAD` this script never signs for.

    @return _key The key.
    @return _submitter The address that submits.
    @return _beneficiary The address repaid.
  */
  function _relayer () private view returns (
    uint256 _key,
    address _submitter,
    address _beneficiary
  ) {
    address _head = vm.envOr("RELAY_HEAD", address(0));
    if (_head != address(0)) {
      return (0, _head, vm.envAddress("RELAY_VAULT"));
    }
    _key = vm.envOr("SUBMITTER_PRIVATE_KEY", uint256(0));
    _submitter = _key != 0 ? vm.addr(_key) : vm.envAddress("SUBMITTER");
    return (_key, _submitter, _submitter);
  }

  /**
    The gas `handleOps` is given for one operation: its declared verification
    and call limits, and room for the EntryPoint's own work around them.

    @param _op The operation.

    @return _ The gas.
  */
  function _gasFor (
    PackedUserOperation memory _op
  ) private pure returns (uint256) {
    uint256 _limits = uint256(_op.accountGasLimits);
    return (_limits >> 128) + (_limits & type(uint128).max) + 150_000;
  }

  /**
    The verifier the account was created with: `ACCOUNT_VERIFIER`, or the
    canonical one.

    @return _ The verifier.
  */
  function _verifier () private view returns (IPQVerifier) {
    return IPQVerifier(vm.envOr("ACCOUNT_VERIFIER", VERIFIER));
  }

  /**
    The account: `ACCOUNT`, or the account the factory gives `PQ_PUBLIC_KEY` and
    the verifier.

    @return _ The account.
  */
  function _resolve () private view returns (address) {
    address _named = vm.envOr("ACCOUNT", address(0));
    if (_named != address(0)) {
      return _named;
    }
    (bytes32 _seed, bytes32 _root) = _publicKey();
    return LibClone.predictDeterministicAddress(
      implementation(), keccak256(abi.encode(_verifier(), _seed, _root)),
      FACTORY
    );
  }

  /**
    `PQ_PUBLIC_KEY`, 36 bytes, as the two words the verifier takes: `PK.seed`
    and `PK.root`, each 18 bytes at the start of its word, the rest zero.

    @return _ The first word.
    @return _ The second word.
  */
  function _publicKey () private view returns (bytes32, bytes32) {
    bytes32 _seedOutput;
    bytes32 _rootOutput;
    bytes memory _key = vm.envBytes("PQ_PUBLIC_KEY");
    if (_key.length != 36) {
      revert MalformedPublicKey(_key.length);
    }
    bytes32 _mask = bytes32(~uint256(type(uint112).max));
    assembly {
      _seedOutput := mload(add(_key, 0x20))
      _rootOutput := mload(add(_key, 0x32))
    }
    _seedOutput &= _mask;
    _rootOutput &= _mask;
    return (_seedOutput, _rootOutput);
  }
}


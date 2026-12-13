// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { IEntryPoint, PackedUserOperation } from
  "../src/interfaces/IEntryPoint.sol";
import { IPQVerifier } from "../src/interfaces/IPQVerifier.sol";
import { PQAccount } from "../src/PQAccount.sol";
import { PQAccountFactory } from "../src/PQAccountFactory.sol";
import { Test } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Post-Quantum Account Test Base
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  What every account test shares: the EntryPoint v0.9 and its SenderCreator,
  their mainnet runtime code etched at their mainnet addresses so that every
  operation runs through the real `handleOps`; the verifier and the factory; and
  keys held by the `pqsa` signer, which the tests reach through FFI. A key file
  lives in `artifacts/test`, readable only by its owner.

  @custom:date December 10th, 2026.
*/
abstract contract Base is
  Test {

  /**
    A public key in the two words the verifier takes.

    @param seed `PK.seed`, 18 bytes at the start of the word.
    @param root `PK.root`, 18 bytes at the start of the word.
  */
  struct Key {
    bytes32 seed;
    bytes32 root;
  }

  /**
    The EntryPoint v0.9's revert for an operation that fails validation.

    @param opIndex The index of the failing operation.
    @param reason The EntryPoint's reason, such as `AA24 signature error`.
  */
  error FailedOp (
    uint256 opIndex,
    string reason
  );

  /// The EntryPoint v0.9, at its mainnet address.
  IEntryPoint internal constant ENTRY_POINT =
    IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);

  /// The `pqsa` binary, built by `make signer`.
  string internal constant PQSA = "../target/release/pqsa";

  /// The verification gas limit the tests give an operation.
  uint256 internal constant VERIFICATION_GAS = 400_000;

  /// The call gas limit the tests give an operation.
  uint256 internal constant CALL_GAS = 300_000;

  /// The leanSPHINCS verifier's artifact, `ethereum/lean-sphincs`'s contract.
  string internal constant VERIFIER_ARTIFACT =
    "src/vendor/lean-sphincs/LeanSphincs.sol:LeanSphincs";

  /// The verifier every test account names.
  IPQVerifier internal verifier;

  /// The factory.
  PQAccountFactory internal factory;

  /// The address that submits operations; it has no authority over any account.
  address payable internal bundler = payable(makeAddr("bundler"));

  /// Put the EntryPoint v0.9 and its SenderCreator at their mainnet addresses.
  function _etchEntryPoint () internal {
    string memory _json = vm.readFile("test/vectors/entrypoint-v09.json");
    vm.etch(address(ENTRY_POINT), vm.parseJsonBytes(_json, ".entryPointCode"));
    vm.etch(
      vm.parseJsonAddress(_json, ".senderCreator"),
      vm.parseJsonBytes(_json, ".senderCreatorCode")
    );
  }

  /// Deploy the EntryPoint, the verifier, and the factory.
  function _deploy () internal {
    _etchEntryPoint();
    verifier = _newVerifier();
    factory = new PQAccountFactory(ENTRY_POINT);
  }

  /**
    Deploy a leanSPHINCS verifier from its artifact, built with upstream's
    settings.

    @return _ The verifier.
  */
  function _newVerifier () internal returns (IPQVerifier) {
    return IPQVerifier(deployCode(VERIFIER_ARTIFACT));
  }

  /**
    The public key of the named test key, made on first use.

    @param _name The key's name.

    @return _ The public key.
  */
  function _key (
    string memory _name
  ) internal returns (Key memory) {
    string[] memory _command = new string[](3);
    _command[0] = "bash";
    _command[1] = "-c";
    _command[2] = string.concat(
      "set -e; mkdir -p ../artifacts/test; k=../artifacts/test/", _name,
      ".key; [ -f $k ] || ", PQSA, " keygen $k > /dev/null; ", PQSA,
      " pubkey $k"
    );
    bytes memory _publicKey = vm.ffi(_command);
    assertEq(_publicKey.length, 36);
    return Key(_split(_publicKey, 0), _split(_publicKey, 18));
  }

  /**
    Eighteen bytes of a public key at the start of a word.

    @param _publicKey The 36-byte public key.
    @param _from Where the eighteen bytes start.

    @return _ The word.
  */
  function _split (
    bytes memory _publicKey,
    uint256 _from
  ) internal pure returns (bytes32) {
    bytes32 _wordOutput;
    assembly {
      _wordOutput := mload(add(add(_publicKey, 0x20), _from))
    }
    _wordOutput &= bytes32(~uint256(type(uint112).max));
    return _wordOutput;
  }

  /**
    The named test key's signature of a digest, as the account signs it: the
    36-byte message of the digest and four zero bytes.

    @param _name The key's name.
    @param _digest The digest.

    @return _ The signature.
  */
  function _sign (
    string memory _name,
    bytes32 _digest
  ) internal returns (bytes memory) {
    string[] memory _command = new string[](4);
    _command[0] = PQSA;
    _command[1] = "sign";
    _command[2] = string.concat("../artifacts/test/", _name, ".key");
    _command[3] = vm.toString(abi.encodePacked(_digest, bytes4(0)));
    return vm.ffi(_command);
  }

  /**
    An unsigned operation of an account.

    @param _account The account.
    @param _callData The call the EntryPoint makes on it.

    @return _ The operation.
  */
  function _userOperation (
    address _account,
    bytes memory _callData
  ) internal view returns (PackedUserOperation memory) {
    PackedUserOperation memory _opOutput;
    _opOutput.sender = _account;
    _opOutput.nonce = ENTRY_POINT.getNonce(_account, 0);
    _opOutput.callData = _callData;
    _opOutput.accountGasLimits = bytes32(VERIFICATION_GAS << 128 | CALL_GAS);
    _opOutput.preVerificationGas = 250_000;
    _opOutput.gasFees = bytes32(uint256(1 gwei) << 128 | 2 gwei);
    return _opOutput;
  }

  /**
    The operation that creates an account and makes its first call.

    @param _publicKey The account's public key.
    @param _callData Its first call.

    @return _ The operation.
  */
  function _createOp (
    Key memory _publicKey,
    bytes memory _callData
  ) internal view returns (PackedUserOperation memory) {
    PackedUserOperation memory _op =
      _userOperation(
        factory.getAddress(verifier, _publicKey.seed, _publicKey.root),
        _callData
      );
    _op.initCode = abi.encodePacked(
      address(factory),
      abi.encodeCall(
        PQAccountFactory.createAccount,
        (verifier, _publicKey.seed, _publicKey.root)
      )
    );
    return _op;
  }

  /**
    Sign an operation with the named test key.

    @param _userOp The operation.
    @param _name The key's name.

    @return _ The signed operation.
  */
  function _signOp (
    PackedUserOperation memory _userOp,
    string memory _name
  ) internal returns (PackedUserOperation memory) {
    _userOp.signature = _sign(_name, ENTRY_POINT.getUserOpHash(_userOp));
    return _userOp;
  }

  /**
    Submit one operation from the bundler, an ordinary address with no authority
    over any account.

    @param _userOp The operation.

    @return _ The gas `handleOps` used.
  */
  function _submit (
    PackedUserOperation memory _userOp
  ) internal returns (uint256) {
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _userOp;
    vm.prank(bundler, bundler);
    uint256 _before = gasleft();
    ENTRY_POINT.handleOps(_ops, bundler);
    return _before - gasleft();
  }

  /**
    The calldata of `PQAccount.execute`.

    @param _target The address called.
    @param _value The ether sent.
    @param _data The calldata.

    @return _ The account's calldata.
  */
  function _execute (
    address _target,
    uint256 _value,
    bytes memory _data
  ) internal pure returns (bytes memory) {
    return abi.encodeCall(PQAccount.execute, (_target, _value, _data));
  }
}


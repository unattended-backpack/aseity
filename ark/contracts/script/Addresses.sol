// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { IEntryPoint } from "../src/interfaces/IEntryPoint.sol";
import { PQAccountFactory } from "../src/PQAccountFactory.sol";
import { Script } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Addresses
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Where CreateX puts the verifier and the factory: for each, its CREATE3 salt,
  the address that salt gives, and the hash of the creation code (constructor
  arguments included) the salt was mined for. A CREATE3 address depends on the
  salt alone, never on the code, and a salt is spent once a contract is at its
  address; so a contract whose creation code changed needs a new salt, and the
  recorded hash is how a stale salt is caught. `make salts` mines a new salt
  with `createxcrunch` for each stale one and writes it here. The salts are
  open: anyone may deploy to these addresses, on any chain, so a contract
  already found at one is checked against the code it should hold before it
  is used.

  The factory creates the account implementation in its constructor, so the
  implementation sits at the factory's first `CREATE` address, and every
  account's address follows from the factory's, the verifier's, and the key.

  @custom:date December 10th, 2026.
*/
abstract contract Addresses is
  Script {

  /**
    One contract this deployment makes.

    @param name The contract's name.
    @param salt Its CreateX salt.
    @param target The address its salt gives.
    @param mined The hash of the creation code its salt was mined for.
    @param initCode Its creation code, with its constructor arguments.
  */
  struct Deployment {
    string name;
    bytes32 salt;
    address target;
    bytes32 mined;
    bytes initCode;
  }

  /**
    A contract at a salt's address holds other code than it should: someone else
    deployed there first.

    @param name The contract's name.
  */
  error Squatted (
    string name
  );

  /**
    The verifier or the factory is not deployed on this chain.

    @param name The contract's name.
  */
  error NotDeployed (
    string name
  );

  /**
    An address holds code that is not a clone of the account implementation.

    @param account The address.
  */
  error NotAnAccount (
    address account
  );

  /// CreateX, at the same address on every chain it is on.
  address internal constant CREATEX =
    0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;

  /// The ERC-4337 EntryPoint v0.9, at the same address on every chain it is on.
  IEntryPoint internal constant ENTRY_POINT =
    IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);

  /**
    The leanSPHINCS verifier's artifact: `ethereum/lean-sphincs`'s contract,
    vendored unmodified under `src/vendor/lean-sphincs` and built with
    upstream's settings. Loaded by artifact so that no file of this project
    embeds it under its own settings.
  */
  string internal constant VERIFIER_ARTIFACT =
    "src/vendor/lean-sphincs/LeanSphincs.sol:LeanSphincs";

  /// LeanSphincs's salt, written by `make salts`.
  bytes32 internal constant VERIFIER_SALT =
    0x0bffeadd9e7044014912fb000000000000000000000000000000000000000000;

  /// The address LeanSphincs's salt gives.
  address internal constant VERIFIER =
    0x0000000037C0099ec03Cb4C16968170062c90ad2;

  /// The hash of the creation code LeanSphincs's salt was mined for.
  bytes32 internal constant VERIFIER_MINED =
    0x9dbe0f0475386696ffd34685d8429a1e934233828332877e32552dd7a507ba88;

  /// PQAccountFactory's salt, written by `make salts`.
  bytes32 internal constant FACTORY_SALT =
    0xb9a1db78edb87b01164a70000000000000000000000000000000000000000000;

  /// The address PQAccountFactory's salt gives.
  address internal constant FACTORY =
    0x000000000679e95F81F4a492806BE8A5877D2878;

  /// The hash of the creation code PQAccountFactory's salt was mined for.
  bytes32 internal constant FACTORY_MINED =
    0x4b1cd0c78bcbd701f4cb0dbff101366fac8ca2f6f39821e2a5792ea1db05f96e;

  /**
    The contracts this deployment makes, in order.

    @return _ The verifier, then the factory.
  */
  function deployments () internal view returns (Deployment[2] memory) {
    return [Deployment(
      "LeanSphincs", VERIFIER_SALT, VERIFIER, VERIFIER_MINED,
      vm.getCode(VERIFIER_ARTIFACT)
    ),
    Deployment(
      "PQAccountFactory", FACTORY_SALT, FACTORY, FACTORY_MINED,
      abi.encodePacked(
        type(PQAccountFactory).creationCode, abi.encode(ENTRY_POINT)
      )
    )];
  }

  /**
    The account implementation, which the factory creates first.

    @return _ Its address.
  */
  function implementation () internal pure returns (address) {
    return vm.computeCreateAddress(FACTORY, 1);
  }

  /**
    Whether the verifier and the factory are deployed here, each checked against
    the code it should hold. Reverts with `Squatted` if one holds other code: on
    a chain where they are not deployed, anyone may put any code at their
    addresses, and a factory there would own every account address it predicts.

    @return _ Whether both are deployed and genuine.
  */
  function contractsDeployed () internal returns (bool) {
    Deployment[2] memory _deployments = deployments();
    bool _deployed = true;
    for (uint256 i = 0; i < 2; ++i) {
      if (_deployments[i].target.code.length == 0) {
        _deployed = false;
      } else {
        check(_deployments[i]);
      }
    }
    return _deployed;
  }

  /**
    Reverts with `NotAnAccount` unless an address with code holds exactly the
    minimal clone of the account implementation: Solady's clone, the runtime of
    `LibClone.initCode` after its nine bytes of constructor. See `isAccount`.

    @param _account The address.
  */
  function checkAccount (
    address _account
  ) internal view {
    if (!isAccount(_account)) {
      revert NotAnAccount(_account);
    }
  }

  /**
    Whether an address holds exactly the minimal clone of the account
    implementation.

    @param _account The address.

    @return _ Whether it does.
  */
  function isAccount (
    address _account
  ) internal view returns (bool) {
    bytes memory _clone =
      abi.encodePacked(
        hex"3d3d3d3d363d3d37363d73", implementation(),
        hex"5af43d3d93803e602a57fd5bf3"
      );
    return keccak256(_account.code) == keccak256(_clone);
  }

  /**
    Reverts with `Squatted` unless the code at a deployment's address is the
    code its creation code makes there. The creation code is run here, off
    chain, and its result compared word for word. The factory holds the address
    of the implementation it created, and the implementation the factory's, so
    those words are put in place before the comparison, and the implementation
    is checked with its factory.

    @param _deployment The deployment found at its address.
  */
  function check (
    Deployment memory _deployment
  ) internal {
    bytes memory _initCode = _deployment.initCode;
    address _local;
    assembly {
      _local := create(0, add(_initCode, 0x20), mload(_initCode))
    }
    bytes memory _expected = _local.code;
    if (_deployment.target == FACTORY) {
      address _localImplementation =
        address(PQAccountFactory(_local).accountImplementation());
      replace(_expected, _word(_localImplementation), _word(implementation()));
      bytes memory _expectedImplementation = _localImplementation.code;
      replace(_expectedImplementation, _word(_local), _word(FACTORY));
      if (
        keccak256(_expectedImplementation) != keccak256(implementation().code)
      ) {
        revert Squatted("PQAccount");
      }
    }

    if (keccak256(_expected) != keccak256(_deployment.target.code)) {
      revert Squatted(_deployment.name);
    }
  }

  /**
    An address as a word, as an immutable holds it.

    @param _address The address.

    @return _ The word.
  */
  function _word (
    address _address
  ) private pure returns (bytes32) {
    return bytes32(uint256(uint160(_address)));
  }

  /**
    Replaces every occurrence of one word with another in code, in place.

    @param _code The code.
    @param _from The word replaced.
    @param _to The word put in its place.
  */
  function replace (
    bytes memory _code,
    bytes32 _from,
    bytes32 _to
  ) private pure {
    for (uint256 i = 0; i + 32 <= _code.length; ++i) {
      bytes32 _w;
      assembly {
        _w := mload(add(add(_code, 0x20), i))
      }
      if (_w == _from) {
        assembly {
          mstore(add(add(_code, 0x20), i), _to)
        }
      }
    }
  }
}


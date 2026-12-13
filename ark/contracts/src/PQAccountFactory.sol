// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { IEntryPoint } from "./interfaces/IEntryPoint.sol";
import { IPQVerifier } from "./interfaces/IPQVerifier.sol";
import { PQAccount } from "./PQAccount.sol";
import { LibClone } from "solady/utils/LibClone.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Post-Quantum Account Factory
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Creates post-quantum accounts as minimal clones at addresses fixed by their
  first verifier and public key. A holder learns the account's address from the
  public key alone, receives assets there before it exists, and creates it with
  the first operation it signs. Anyone may create any account; creation gives
  the creator nothing, since the account answers only to its key.

  @custom:date December 10th, 2026.
*/
contract PQAccountFactory {

  /**
    Emitted when an account is created.

    @param account The account.
    @param verifier Its first verifier.
    @param publicKeySeed Its first public key's first word.
    @param publicKeyRoot Its first public key's second word.
  */
  event AccountCreated (
    address indexed account,
    IPQVerifier indexed verifier,
    bytes32 publicKeySeed,
    bytes32 publicKeyRoot
  );

  /// The EntryPoint every account trusts.
  IEntryPoint public immutable entryPoint;

  /// The implementation every account clones.
  PQAccount public immutable accountImplementation;

  /**
    Construct the factory and the implementation it clones.

    @param _entryPoint The EntryPoint every account trusts.
  */
  constructor (
    IEntryPoint _entryPoint
  ) {
    entryPoint = _entryPoint;
    accountImplementation = new PQAccount(_entryPoint);
  }

  /**
    Create the account of a verifier and a public key, or return it if it
    exists. The EntryPoint calls this through an operation's `initCode`.

    @param _verifier The account's first verifier.
    @param _publicKeySeed The account's first public key's first word.
    @param _publicKeyRoot The account's first public key's second word.

    @return _ The account.
  */
  function createAccount (
    IPQVerifier _verifier,
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot
  ) external returns (address) {
    address _account = getAddress(_verifier, _publicKeySeed, _publicKeyRoot);
    if (_account.code.length != 0) {
      return _account;
    }
    LibClone.cloneDeterministic(
      address(accountImplementation),
      _salt(_verifier, _publicKeySeed, _publicKeyRoot)
    );
    PQAccount(payable(_account)).initialize(
      _verifier, _publicKeySeed, _publicKeyRoot
    );
    emit AccountCreated(_account, _verifier, _publicKeySeed, _publicKeyRoot);
    return _account;
  }

  /**
    The address of the account of a verifier and a public key, whether or not it
    exists.

    @param _verifier The account's first verifier.
    @param _publicKeySeed The account's first public key's first word.
    @param _publicKeyRoot The account's first public key's second word.

    @return _ The address.
  */
  function getAddress (
    IPQVerifier _verifier,
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot
  ) public view returns (address) {
    return LibClone.predictDeterministicAddress(
      address(accountImplementation),
      _salt(_verifier, _publicKeySeed, _publicKeyRoot), address(this)
    );
  }

  /**
    The CREATE2 salt of the account of a verifier and a public key.

    @param _verifier The account's first verifier.
    @param _publicKeySeed The account's first public key's first word.
    @param _publicKeyRoot The account's first public key's second word.

    @return _ The salt.
  */
  function _salt (
    IPQVerifier _verifier,
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot
  ) internal pure returns (bytes32) {
    return keccak256(abi.encode(_verifier, _publicKeySeed, _publicKeyRoot));
  }
}


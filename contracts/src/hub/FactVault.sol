// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "./Hub.sol";

/// A payout names a fact the hub never stated.
error NotStated ();

/// A payout was made before.
error Spent ();

/// The vault could not send what a payout asks.
error NotSent ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title FactVault
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A contract that is no machine of the hub and acts on its facts: a hash-locked
  vault. Whoever knows the secret whose hash with itself is `lock` directs a
  payout, by a proof of the lock program (`crates/hubsettle`, `lock`) that the
  hub has stated as a fact. The secret is never on chain: the proof stays with
  whoever bundles it, and a zero-knowledge one keeps it even from them.

  The lock program states the fact `hash(lock, payload)`. A fact holds forever
  and anyone who sees it can present it, so everything it authorizes is in the
  payload, which this contract builds itself: this chain, this vault, the
  recipient, the amount and a nonce. A fact for another vault, chain, recipient
  or amount is another fact; one for this payout pays once (`spent`).

  @custom:date December 11th, 2026.
*/
contract FactVault {

  /// The hub whose facts the vault acts on.
  Hub public immutable hub;

  /// The lock program's id.
  bytes32 public immutable program;

  /// The hash of the secret with itself.
  bytes32 public immutable lock;

  /// The payouts made, by their fact.
  mapping (
    bytes32 _fact => bool _spent
  ) public spent;

  /**
    A payout of `amount` was made to `to`, for the fact `fact`.

    @param to The recipient.
    @param amount The amount, in wei.
    @param fact The fact it was made for.
  */
  event Paid (
    address indexed to,
    uint256 amount,
    bytes32 fact
  );

  /**
    Binds the vault to its hub, its lock program and its lock.

    @param _hub The hub.
    @param _program The lock program's id.
    @param _lock The hash of the secret with itself.
  */
  constructor (
    Hub _hub,
    bytes32 _program,
    bytes32 _lock
  ) payable {
    hub = _hub;
    program = _program;
    lock = _lock;
  }

  /// The vault takes deposits.
  receive () external payable { }

  /**
    What a lock proof must bind to direct a payout: this chain, this vault, the
    recipient, the amount and the nonce, hashed.

    @param _to The recipient.
    @param _amount The amount.
    @param _nonce Any number, so that the same payout may be made again.

    @return _ The payload.
  */
  function payload (
    address _to,
    uint256 _amount,
    uint256 _nonce
  ) public view returns (bytes32) {
    return keccak256(abi.encode(block.chainid, address(this), _to, _amount, _nonce));
  }

  /**
    The fact a payout needs the hub to have stated: `hash(lock, payload)`.

    @param _to The recipient.
    @param _amount The amount.
    @param _nonce The nonce.

    @return _ The fact.
  */
  function factOf (
    address _to,
    uint256 _amount,
    uint256 _nonce
  ) public view returns (bytes32) {
    return keccak256(abi.encodePacked(lock, payload(_to, _amount, _nonce)));
  }

  /**
    Pay `amount` to `to`, once, if the hub stated the fact for it: as entry
    `index` of the set of root `root`, by `path` (`Hub.isFact`), or recorded
    for good (`Hub.holds`) when `path` is empty and `root` zero. Anyone sends
    it: the fact says where the money goes.

    @param _to The recipient.
    @param _amount The amount.
    @param _nonce The nonce.
    @param _root The set of facts the hub stated it in, or zero.
    @param _index The fact's place in the set.
    @param _path The Merkle path; reverts with `NotStated` unless the fact
      holds, and with `Spent` if it was paid.
  */
  function pay (
    address payable _to,
    uint256 _amount,
    uint256 _nonce,
    bytes32 _root,
    uint256 _index,
    bytes32[] calldata _path
  ) external {
    bytes32 _fact = factOf(_to, _amount, _nonce);
    if (spent[_fact]) {
      revert Spent();
    }
    bool _stated = _root == 0
      ? hub.holds(program, _fact)
      : hub.isFact(program, _fact, _root, _index, _path);
    if (!_stated) {
      revert NotStated();
    }
    spent[_fact] = true;
    emit Paid(_to, _amount, _fact);
    (bool _ok, ) = _to.call{ value: _amount }("");
    if (!_ok) {
      revert NotSent();
    }
  }
}

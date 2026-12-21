// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "./Hub.sol";
import { Codec } from "../machine/Codec.sol";

/// An exit is read under a configuration the machine neither stands at nor
/// had pinned on the hub.
error NotPinned ();

/// An exit named is not one the configuration's outbox holds.
error NoExit ();

/// An exit was executed or given up before.
error Paid ();

/// The vault could not send what an exit gives up to its payee.
error NotSent ();

/// An exit's target is the hub or this vault, which the vault never calls: the
/// vault is its machine's creator, the one account the hub takes a message's
/// origin and wei from.
error Forbidden ();

/// An exit carries data and its target has no code.
error NoTarget ();

/// Only an exit's owner gives it up.
error NotOwner ();

/// A post's head is a cancel's tag, which only `cancel` posts.
error Reserved ();

/**
  The configuration of a machine of the standard, opened: its hash is
  `H(H(app, inbox), H(H(held, escrow), H(H(outbox, exits), posted)))`.

  @param app The kind's own word.
  @param inbox The inbox word: the accumulator of the messages consumed, with
    the verdict chain once it is not zero (`Hub.inboxWord`).
  @param held The wei deposited and not paid out.
  @param outbox The root of the outbox.
  @param exits How many exits the outbox holds.
  @param escrow The escrow's word: `H(root, entries)`, of the root of its
    tree and how many entries it has had.
  @param posted The posted part's word: the spent tags, the batch cursor and
    the latest batch end (`docs/posted-standard.md`), opaque to the vault.
*/
struct Envelope {
  bytes32 app;
  bytes32 inbox;
  uint256 held;
  bytes32 outbox;
  uint256 exits;
  bytes32 escrow;
  bytes32 posted;
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title MachineVault
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A machine of the standard, on L1: the one contract that creates it, posts to
  it, holds its ether and pays its exits. Any kind runs under it.

  The vault creates its machine in its constructor, so the hub knows the vault
  as the machine's creator, and the creator alone posts. Anyone posts through
  the vault (`post`), with ether or without: the message is from the caller,
  holding the ether sent, and the inbox commits to both.

  The machine's configuration holds an outbox: a Merkle tree of depth 32 whose
  leaf `i` is exit `i` (`exit`), a call the machine makes on L1: its target,
  the wei it sends, its data, the account inside the machine it is from, and
  the L1 account that may give it up. A payment is a call with no data. The
  standard library of the machine's guest appends an exit only out of the wei
  it holds, so the exits of the machine never come to more than was posted
  into it. Anyone shows an exit under the configuration the machine stands
  at, or under one pinned on the hub (`Hub.pin`), and the vault executes it
  once (`execute`): only a call that succeeds is done, so an exit too short of
  gas is executed again with more. Its owner alone gives it up (`abandon`).
  The outbox only grows, so an exit stays under every later configuration; a
  pin keeps an exit good while settlements move the machine on.

  It holds an escrow too: a tree of the same depth whose leaf `i` is the
  entry of a private message's commitment, a message of 48 bytes, the tag
  cell `PRIVATE` then the commitment, its ether kept for the reveal that
  claims it: an entry
  of a later batch, of a kind whose machine has one. Its poster
  takes it back with a cancel (`cancel`), which no operator can keep from
  the machine.

  @custom:date December 11th, 2026.
*/
contract MachineVault {

  /// The depth of the outbox and of the escrow.
  uint256 public constant DEPTH = 32;

  /**
    A message's head is its first sixteen bytes, zero-padded. A message of 48
    bytes whose head is one of these tags is the standard's, not the kind's:
    `PRIVATE` then a private commitment puts its ether in the escrow, and
    `CANCEL` then an entry's number cancels it. Of any other length, either
    pays its ether back.
  */
  bytes16 public constant PRIVATE = "pcs/priv";
  bytes16 public constant CANCEL = "pcs/cncl";

  /// The posted part's word of a machine's first configuration: the spent-tag
  /// tree holding only its head, no batch open
  /// (`aseity::Ledger::posted_word` of the empty ledger).
  bytes32 public constant POSTED_EMPTY =
    0x00a587685dbad4c2600b732e3721609dcbf23bd8bbec460ca22a3e25b24e48d4;

  /// The hub the machine settles on.
  Hub public immutable hub;

  /// The machine's index on the hub.
  uint256 public immutable machine;

  /// The exits done, executed or given up, by index.
  mapping (
    uint256 _index => bool _paid
  ) public paid;

  /// The origin of the exit whose call is under way: what `origin` says.
  bytes32 private transient current;

  /**
    Exit `index` was executed: its call of `to`, with `value` wei, succeeded.

    @param index The exit's index in the outbox.
    @param to The account called.
    @param value The wei sent.
  */
  event Executed (
    uint256 indexed index,
    address indexed to,
    uint256 value
  );

  /**
    Exit `index` was given up by its owner, its wei sent to `payee`.

    @param index The exit's index in the outbox.
    @param owner The exit's owner.
    @param payee The account paid.
    @param value The wei paid.
  */
  event Abandoned (
    uint256 indexed index,
    address indexed owner,
    address payee,
    uint256 value
  );

  /**
    Create the machine on `hub`, of kind `kind`, from the envelope of the kind's
    genesis word with an empty inbox, outbox and purse.

    @param _hub The hub.
    @param _kind The machine's kind: the id of the program it runs.
    @param _app The kind's word in the machine's first configuration.
    @param _name The machine's name.
    @param _programs The program the machine fixes for each kind of posted
      message, kind 1 first (`Hub.createWithPrograms`), or none.
  */
  constructor (
    Hub _hub,
    bytes32 _kind,
    bytes32 _app,
    string memory _name,
    bytes32[] memory _programs
  ) {
    hub = _hub;
    machine = _programs.length == 0
      ? _hub.create(_kind, genesis(_app), _name)
      : _hub.createWithPrograms(_kind, genesis(_app), _name, _programs);
  }

  /**
    Post a message to the machine, from the caller, holding the ether sent.

    @param _message The message's bytes; reverts with `Reserved` if its head
      is `CANCEL`.

    @return _ What the inbox commits to of the message.
  */
  function post (
    bytes calldata _message
  ) external payable returns (bytes32) {
    if (bytes16(_message) == CANCEL) {
      revert Reserved();
    }
    return hub.post(machine, msg.sender, msg.value, _message);
  }

  /**
    Cancel escrow entry `index`: if the caller posted its commitment and no
    reveal claimed it, its ether is paid back to the caller as an exit, with
    the ether sent. A cancel of any other entry pays back only that.

    @param _index The entry's index in the escrow.

    @return _ What the inbox commits to of the cancel.
  */
  function cancel (
    uint256 _index
  ) external payable returns (bytes32) {
    return hub.post(
      machine, msg.sender, msg.value, abi.encodePacked(CANCEL, _index)
    );
  }

  /**
    The hash of a configuration.

    @param _e The configuration, opened.

    @return _ `H(H(app, inbox), H(H(held, escrow), H(H(outbox, exits), posted)))`.
  */
  function configuration (
    Envelope memory _e
  ) public pure returns (bytes32) {
    return Codec.hash(
      Codec.hash(_e.app, _e.inbox),
      Codec.hash(
        Codec.hash(bytes32(_e.held), _e.escrow),
        Codec.hash(Codec.hash(_e.outbox, bytes32(_e.exits)), _e.posted)
      )
    );
  }

  /**
    The hash of a machine's first configuration: the kind's word, and nothing
    consumed, held or owed.

    @param _app The kind's word.

    @return _ The configuration's hash.
  */
  function genesis (
    bytes32 _app
  ) public pure returns (bytes32) {
    return configuration(Envelope({
      app: _app, inbox: 0, held: 0, outbox: empty(), exits: 0,
      escrow: Codec.hash(empty(), 0), posted: POSTED_EMPTY
    }));
  }

  /**
    The root of an outbox of no exit: `z_32`, where `z_0` is the zero word and
    `z_(k+1) = H(z_k, z_k)`.

    @return _ The root.
  */
  function empty () public pure returns (bytes32) {
    bytes32 _node;
    for (uint256 k = 0; k < DEPTH; ++k) {
      _node = Codec.hash(_node, _node);
    }
    return _node;
  }

  /**
    The leaf of an exit.

    @param _to The account the exit calls, as a word.
    @param _value The wei it sends.
    @param _data The digest of the data it calls with (`Codec.flat`).
    @param _origin The account inside the machine it is from.
    @param _owner The account that may give it up, as a word.

    @return _ `H(H(to, value), H(H(data, origin), owner))`.
  */
  function exit (
    bytes32 _to,
    uint256 _value,
    bytes32 _data,
    bytes32 _origin,
    bytes32 _owner
  ) public pure returns (bytes32) {
    return Codec.hash(
      Codec.hash(_to, bytes32(_value)),
      Codec.hash(Codec.hash(_data, _origin), _owner)
    );
  }

  /**
    The account inside the machine the exit whose call is under way is from:
    what a target asks, with the vault as its caller, to know who in the
    machine called it. Zero outside a call, and for a payment.

    @return _ The origin.
  */
  function origin () external view returns (bytes32) {
    return current;
  }

  /**
    An account as the word an exit names it by.

    @param _account The account.

    @return _ The address in the word's low twenty bytes.
  */
  function word (
    address _account
  ) public pure returns (bytes32) {
    return bytes32(uint256(uint160(_account)));
  }

  /**
    The root an outbox has if `leaf` is at `index` with siblings `path`, the
    lowest first. At height `k` the node is the right child if bit `k` of the
    index is set.

    @param _leaf The leaf.
    @param _index Its index, below `2^DEPTH`.
    @param _path Its siblings.

    @return _ The root.
  */
  function climb (
    bytes32 _leaf,
    uint256 _index,
    bytes32[DEPTH] calldata _path
  ) public pure returns (bytes32) {
    bytes32 _node = _leaf;
    for (uint256 k = 0; k < DEPTH; ++k) {
      _node = (_index >> k) & 1 == 1
        ? Codec.hash(_path[k], _node)
        : Codec.hash(_node, _path[k]);
    }
    return _node;
  }

  /**
    Execute exit `index` of the configuration the machine stands at, or of one
    pinned, once: call its target with its wei and its data, and nothing else.
    Anyone executes it. The call has all the gas the caller gives, and if it
    fails, this reverts with the target's own error: nothing is written, and
    the exit waits to be executed again. So no gas a caller gives decides an
    exit's fate, and none of a gas schedule's prices is assumed here. While the
    call is under way `origin` says who in the machine it is from.

    @param _e The configuration the machine stands at on the hub, or one the
      hub pinned for it; reverts with `NotPinned` otherwise.
    @param _index The exit's index; reverts with `NoExit` unless it is below
      `exits` and the leaf climbs to `outbox`, and with `Paid` if it is done.
    @param _to The account it calls, as a word, read as the address in its low
      twenty bytes; reverts with `NoTarget` if the exit carries data and that
      address has no code, and with `Forbidden` if it is the hub or this vault.
    @param _value The wei it sends.
    @param _data The data it calls with.
    @param _origin The account inside the machine it is from.
    @param _owner The account that may give it up.
    @param _path The leaf's siblings, the lowest first.
  */
  function execute (
    Envelope calldata _e,
    uint256 _index,
    bytes32 _to,
    uint256 _value,
    bytes calldata _data,
    bytes32 _origin,
    bytes32 _owner,
    bytes32[DEPTH] calldata _path
  ) external {
    open(
      _e, _index, exit(_to, _value, Codec.flat(_data), _origin, _owner), _path
    );
    address _target = address(uint160(uint256(_to)));
    if (_target == address(hub) || _target == address(this)) {
      revert Forbidden();
    }
    if (_data.length != 0 && _target.code.length == 0) {
      revert NoTarget();
    }
    bytes32 _outer = current;
    current = _origin;
    (bool _done, bytes memory _out) = _target.call{ value: _value }(_data);
    if (!_done) {
      assembly ("memory-safe") {
        revert(add(_out, 0x20), mload(_out))
      }
    }
    current = _outer;
    emit Executed(_index, _target, _value);
  }

  /**
    Give up exit `index` of the configuration the machine stands at, or of one
    pinned: its owner alone, for a call that cannot succeed, or a payment it
    would have sent elsewhere. Its wei goes to `payee`, with no data; the exit
    is done.

    @param _e The configuration, as `execute` reads it.
    @param _index The exit's index, as `execute` reads it.
    @param _to The account the exit calls, as a word.
    @param _value The wei it sends.
    @param _data The digest of the data it calls with (`Codec.flat`).
    @param _origin The account inside the machine it is from.
    @param _owner The account that may give it up, as a word, read as the
      address in its low twenty bytes; reverts with `NotOwner` unless it is the
      caller.
    @param _path The leaf's siblings, the lowest first.
    @param _payee Where its wei goes; reverts with `NotSent` if it takes none.
  */
  function abandon (
    Envelope calldata _e,
    uint256 _index,
    bytes32 _to,
    uint256 _value,
    bytes32 _data,
    bytes32 _origin,
    bytes32 _owner,
    bytes32[DEPTH] calldata _path,
    address _payee
  ) external {
    if (address(uint160(uint256(_owner))) != msg.sender) {
      revert NotOwner();
    }
    open(_e, _index, exit(_to, _value, _data, _origin, _owner), _path);
    (bool _sent, ) = _payee.call{ value: _value }("");
    if (!_sent) {
      revert NotSent();
    }
    emit Abandoned(_index, msg.sender, _payee, _value);
  }

  /**
    Mark exit `index`, whose leaf is `leaf`, done: it must be one the
    configuration `e` holds, which the machine stands at or had pinned, and not
    done before.

    @param _e The configuration.
    @param _index The exit's index.
    @param _leaf The exit's leaf.
    @param _path The leaf's siblings, the lowest first.
  */
  function open (
    Envelope calldata _e,
    uint256 _index,
    bytes32 _leaf,
    bytes32[DEPTH] calldata _path
  ) private {
    bytes32 _configuration = configuration(_e);
    if (
      _configuration != hub.configurationOf(machine) &&
      !hub.pinned(machine, _configuration)
    ) {
      revert NotPinned();
    }
    if (
      _index >= _e.exits ||
      _index >> DEPTH != 0 ||
      climb(_leaf, _index, _path) != _e.outbox
    ) {
      revert NoExit();
    }
    if (paid[_index]) {
      revert Paid();
    }
    paid[_index] = true;
  }
}

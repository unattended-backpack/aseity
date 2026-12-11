// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Codec } from "../machine/Codec.sol";
import { F } from "../verifier/F.sol";
import { Verifier, Program } from "../verifier/Verifier.sol";

/**
  One machine's step in a settlement: where it starts, where it moves to, and
  the run of messages it consumes on the way.

  @param machine The machine's index in `machines`.
  @param before The hash of the configuration the step starts from.
  @param afterwards The hash of the configuration the step moves the machine to.
  @param consumed The inbox accumulator of the messages the machine has consumed
    by the end of the step.
  @param queue The machine's queue position at the end of the step's run: the
    first queued message it leaves unconsumed.
  @param batched Whether the run holds any message that was not queued.
*/
struct Step {
  uint256 machine;
  bytes32 before;
  bytes32 afterwards;
  bytes32 consumed;
  uint256 queue;
  bool batched;
}

/**
  One message of a run (`Hub.stage`).

  @param kind `QUEUED` (the next queued message; both streams empty), `WHOLE`
    (both streams, given here) or `WITNESSED` (the first stream only; the second
    is the prover's, and the proof answers for it).
  @param first The message's first byte string.
  @param second The message's second byte string.
*/
struct Entry {
  uint8 kind;
  bytes first;
  bytes second;
}

/// A call names a machine nobody created.
error UnknownMachine ();

/// A run is extended from no run that was recorded.
error UnknownRun ();

/// A run takes a queued message nobody has posted yet.
error EmptyQueue ();

/// An entry of a run is of no kind, or carries bytes its kind has none of.
error BadEntry ();

/// No step of a settlement applied.
error NothingSettled ();

/// A machine's name is empty, or longer than `MAX_NAME` bytes.
error BadName ();

/// No verification of the steps a settlement names has finished.
error NotVerified ();

/// A settlement lists no step, or more than one root holds.
error StepCount ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Hub
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The hub on L1: a settlement layer for any number of machines, each of its own
  kind.

  A machine's kind is the leanVM program it runs, known here by its id alone:
  the hash of its instruction rows (`crates/hub`, `app`). Anyone creates a
  machine: a kind, the hash of the configuration the machine starts from, and a
  name for people to know it by, which only the `Created` log keeps. Anyone
  posts a message to a machine: two byte strings, whose meaning is its kind's,
  as calldata. The machine's inbox hashes each as the bytes they are
  (`Codec.flat`) and chains the hash of the two digests into its accumulator:
  the order of posting is the order the machine consumes its messages in.

  Messages reach a machine two ways. Anyone posts one to its queue, on L1; anyone
  stages a run of messages for it (`stage`): queued ones in the queue's order,
  and others carried whole or witnessed, whose bytes the run's log keeps. A
  settlement consumes a run that starts where the machine's last one ended. A
  run that holds anything but queued messages settles only while no message has
  waited in the queue longer than `DEADLINE`: nobody can keep a queued message
  out for long.

  Anyone settles: one root of the hub's proof tree, verified by `verifier`
  against the one program this contract was deployed for, which is the tree's
  join and is no machine's kind. The root states a step for each of up to
  `MAX_STEPS` machines. Beneath it, each kind's proofs were verified by the
  join, which read the kind's rows, hashed them to the id a machine names, and
  answered for them itself. So this contract verifies one proof of one program
  whatever the kinds are and however many there are, and never learns a kind's
  bytecode.

  Nothing here has an owner, and nothing depends on who calls. A machine's
  statement is built from this contract's own values: the chain, this address,
  the machine's index, its kind, its settled configuration. The machines share
  a root and nothing else: a machine whose kind has no proofs settles nothing
  and stops no other.

  The verifier does not check the join's commitment against a bytecode, and this
  contract does not check a kind against one. Whoever relies on a machine checks
  both once: `iv`, `logBytecode`, `programRoot` and `programRate` against the
  join they expect, and the machine's `kind` against the program they expect it
  to run.

  @custom:date December 9th, 2026.
*/
contract Hub {

  /**
    A machine: its kind, where it has been settled to, and its queue.

    @param kind The machine's kind: the id of the program it runs.
    @param configuration The hash of the machine's configuration, as far as it
      has been settled.
    @param inbox The inbox accumulator of the messages the machine has consumed
      as far as it has been settled: the one its configuration states.
    @param messages How many messages have been posted to the machine's queue;
      the index the next one takes.
    @param taken The first queued message no settlement has consumed.
  */
  struct Machine {
    bytes32 kind;
    bytes32 configuration;
    bytes32 inbox;
    uint256 messages;
    uint256 taken;
  }

  /**
    A message in a machine's queue.

    @param commitment What the inbox commits to of it.
    @param time The timestamp of the block it was posted in.
  */
  struct Queued {
    bytes32 commitment;
    uint64 time;
  }

  /**
    Machine `machine` was created, of kind `kind`, from the configuration of
    hash `genesis`. The name is kept here and nowhere else.

    @param machine The machine's index.
    @param kind The machine's kind: the id of the program it runs.
    @param genesis The hash of the configuration the machine starts from.
    @param name The machine's name, for people to know it by.
  */
  event Created (
    uint256 indexed machine,
    bytes32 indexed kind,
    bytes32 genesis,
    string name
  );

  /**
    Message `index` of `machine` was posted to its queue: its two strings,
    whole, and what the inbox commits to of it. The queue's messages are
    consumed in the order of these logs.

    @param machine The machine's index.
    @param index The message's position in the machine's queue, from zero.
    @param commitment What the inbox commits to of the message.
    @param first The message's first byte string, as posted.
    @param second The message's second byte string, as posted.
  */
  event Posted (
    uint256 indexed machine,
    uint256 index,
    bytes32 commitment,
    bytes first,
    bytes second
  );

  /**
    A run of `machine` was extended: from where it stood (`at`, `atQueue`,
    `atBatched`), by the entries of the `stage` call, to `reached`,
    `reachedQueue` and `reachedBatched`. The run starts at `from` and
    `fromQueue`. The entries' bytes are in the call's calldata, not here: a
    reader takes them from the transaction's input, or from a trace of it when
    the call was made from inside another contract, and knows them for the
    call's by the accumulator they reach. A queued entry is the queue's next
    message.

    @param machine The machine's index.
    @param from The accumulator the run starts from.
    @param fromQueue The queue position the run starts from.
    @param at The accumulator the run stood at before these entries.
    @param atQueue The queue position it stood at.
    @param atBatched Whether it held a message that was not queued.
    @param reached The accumulator after these entries.
    @param reachedQueue The queue position after them.
    @param reachedBatched Whether the run now holds one that was not queued.
  */
  event Staged (
    uint256 indexed machine,
    bytes32 from,
    uint256 fromQueue,
    bytes32 at,
    uint256 atQueue,
    bool atBatched,
    bytes32 reached,
    uint256 reachedQueue,
    bool reachedBatched
  );

  /**
    A step of `machine` was settled: its configuration moved from `before` to
    `afterwards`, consuming the run from the last settled accumulator and queue
    position to `inbox`, `queue` and `batched`. A machine listed twice in one
    settlement logs once per step.

    @param machine The machine's index.
    @param before The hash of the configuration settled before the step.
    @param afterwards The hash of the configuration the step settled.
    @param inbox The inbox accumulator of the messages consumed by the end of
      the step.
    @param queue The first queued message left unconsumed.
    @param batched Whether the run held a message that was not queued.
  */
  event Settled (
    uint256 indexed machine,
    bytes32 before,
    bytes32 afterwards,
    bytes32 inbox,
    uint256 queue,
    bool batched
  );

  /**
    A verified step of `machine` did not apply, for `reason`: 1, the machine
    stands elsewhere than `before`; 2, its run was never staged from where the
    machine's last one ended; 3, it holds messages that were not queued while a
    queued one has waited past the deadline.

    @param machine The machine's index.
    @param before The configuration the step starts from.
    @param reason Why it did not apply.
  */
  event Skipped (
    uint256 indexed machine,
    bytes32 before,
    uint256 reason
  );

  /**
    The steps one root states, at most: the children one bundle of the proof
    tree takes.
  */
  uint256 public constant MAX_STEPS = 16;

  /// The bytes a machine's name holds, at most.
  uint256 public constant MAX_NAME = 64;

  /**
    How long a queued message may wait before runs that hold anything else stop
    settling for its machine.
  */
  uint256 public constant DEADLINE = 30 minutes;

  /// The kinds of an `Entry`.
  uint8 public constant QUEUED = 0;
  uint8 public constant WHOLE = 1;
  uint8 public constant WITNESSED = 2;

  /**
    The tags that end the hash of one machine's word and of a root's list of
    words (`crates/hub`, `statement`): sixteen bytes after the words, the list's
    with its count in the high half.
  */
  bytes16 private constant TAG_ONE = "hub/one";

  /**
    The tag that ends the hash of a root's list of words, the list's count after
    it (see `TAG_ONE`).
  */
  bytes8 private constant TAG_LIST = "hub/list";

  /// The verifier whose finished verifications settle roots here.
  Verifier public immutable verifier;

  /**
    The program every settled root ran: the proof tree's join, by its
    commitment.
  */
  bytes32 public immutable iv;

  /// The join's log size in instructions.
  uint256 public immutable logBytecode;

  /// The level-0 Merkle root of the join's stacked bytecode.
  bytes32 public immutable programRoot;

  /**
    The join's `logInvRate`: its bytecode is committed at rate `2^-programRate`.
  */
  uint256 public immutable programRate;

  /// `verifier.programId` of those four.
  bytes32 public immutable programId;

  /// This chain and this contract: what every machine's domain starts from.
  bytes32 public immutable base;

  /// Every machine created, by index.
  Machine[] public machines;

  /// Every machine's queue, by position.
  mapping (
    uint256 _machine => mapping (
      uint256 _index => Queued _queued
    )
  ) public queue;

  /// The runs staged, by `runKey`.
  mapping (
    bytes32 _key => bool _staged
  ) public staged;

  /**
    Binds the hub to `verifier_` and the join, and computes `programId` and
    `base`.

    @param _verifier_ The verifier that settles roots.
    @param _program The join, by its commitment: the one program every settled
      root must have run.
  */
  constructor (
    Verifier _verifier_,
    Program memory _program
  ) {
    verifier = _verifier_;
    iv = _program.iv;
    logBytecode = _program.logBytecode;
    programRoot = _program.root;
    programRate = _program.logInvRate;
    programId = keccak256(
      abi.encode(
        _program.iv, _program.logBytecode, _program.root, _program.logInvRate
      )
    );
    base = Codec.domain(block.chainid, address(this));
  }

  /**
    Create a machine of kind `kind` from the configuration of hash `genesis`.
    Its index is returned.

    @param _kind The machine's kind: the id of the program it runs.
    @param _genesis The hash of the configuration the machine starts from.
    @param _name The machine's name, from 1 to `MAX_NAME` bytes; reverts with
      `BadName` otherwise. Only the `Created` log keeps it.

    @return _ The new machine's index.
  */
  function create (
    bytes32 _kind,
    bytes32 _genesis,
    string calldata _name
  ) external returns (uint256) {
    if (bytes(_name).length == 0 || bytes(_name).length > MAX_NAME) {
      revert BadName();
    }
    uint256 _machine = machines.length;
    machines.push(Machine({
        kind: _kind,
        configuration: _genesis,
        inbox: 0,
        messages: 0,
        taken: 0
      })
    );
    emit Created(_machine, _kind, _genesis, _name);
    return _machine;
  }

  /**
    How many machines have been created.

    @return _ The length of `machines`.
  */
  function count () external view returns (uint256) {
    return machines.length;
  }

  /**
    Post a message to `machine`: two byte strings, each at most
    `Codec.MAX_BYTES` long.

    @param _machine The machine's index; reverts with `UnknownMachine` unless it
      was created.
    @param _first The message's first byte string.
    @param _second The message's second byte string.

    @return _ What the inbox commits to of the message.
  */
  function post (
    uint256 _machine,
    bytes calldata _first,
    bytes calldata _second
  ) public returns (bytes32) {
    if (_machine >= machines.length) {
      revert UnknownMachine();
    }
    Machine storage m = machines[_machine];
    bytes32 _commitment = Codec.hash(Codec.flat(_first), Codec.flat(_second));
    uint256 _index = m.messages++;
    queue[_machine][_index] =
      Queued({ commitment: _commitment, time: uint64(block.timestamp) });
    emit Posted(_machine, _index, _commitment, _first, _second);
    return _commitment;
  }

  /**
    The key a run is recorded by: its machine, where it starts, where it has
    reached, and whether it holds a message that was not queued.

    @param _machine The machine's index.
    @param _from The accumulator the run starts from.
    @param _fromQueue The queue position it starts from.
    @param _reached The accumulator it has reached.
    @param _reachedQueue The queue position it has reached.
    @param _batched Whether it holds a message that was not queued.

    @return _ The key.
  */
  function runKey (
    uint256 _machine,
    bytes32 _from,
    uint256 _fromQueue,
    bytes32 _reached,
    uint256 _reachedQueue,
    bool _batched
  ) public pure returns (bytes32) {
    return keccak256(
      abi.encode(
        _machine, _from, _fromQueue, _reached, _reachedQueue, _batched
      )
    );
  }

  /**
    Extend a run of `machine` by `entries`. The run starts at `from` and
    `fromQueue` and stands at `at`, `atQueue`, `atBatched`: recorded before, or
    the run of no message (`at` and `atQueue` are `from` and `fromQueue`, and
    `atBatched` false). Anyone stages, and a run never settled changes nothing.

    @param _machine The machine's index; reverts with `UnknownMachine` unless it
      was created.
    @param _from The accumulator the run starts from.
    @param _fromQueue The queue position the run starts from.
    @param _at The accumulator the run stands at.
    @param _atQueue The queue position it stands at.
    @param _atBatched Whether it holds a message that was not queued; reverts
      with `UnknownRun` unless the run so far was recorded.
    @param _entries The messages, in order; reverts with `EmptyQueue` on a
      queued one beyond the queue, `BadEntry` on an entry of no kind or with
      bytes its kind has none of, and `TooLong` on a stream too long.

    @return _reached The accumulator the run reaches.
    @return _reachedQueue The queue position it reaches.
    @return _batched Whether it now holds a message that was not queued.
  */
  function stage (
    uint256 _machine,
    bytes32 _from,
    uint256 _fromQueue,
    bytes32 _at,
    uint256 _atQueue,
    bool _atBatched,
    Entry[] calldata _entries
  ) external returns (
    bytes32 _reached,
    uint256 _reachedQueue,
    bool _batched
  ) {
    if (_machine >= machines.length) {
      revert UnknownMachine();
    }
    bool _empty = _at == _from && _atQueue == _fromQueue && !_atBatched;
    if (
      !_empty &&
      !staged[runKey(_machine, _from, _fromQueue, _at, _atQueue, _atBatched)]
    ) {
      revert UnknownRun();
    }
    (_reached, _reachedQueue, _batched) = (_at, _atQueue, _atBatched);
    uint256 _messages = machines[_machine].messages;
    for (uint256 i = 0; i < _entries.length; ++i) {
      Entry calldata _entry = _entries[i];
      bytes32 _commitment;
      if (_entry.kind == QUEUED) {
        if (_entry.first.length != 0 || _entry.second.length != 0) {
          revert BadEntry();
        }
        if (_reachedQueue >= _messages) {
          revert EmptyQueue();
        }
        _commitment = queue[_machine][_reachedQueue++].commitment;
      } else if (_entry.kind == WHOLE) {
        _commitment =
          Codec.hash(Codec.flat(_entry.first), Codec.flat(_entry.second));
        _batched = true;
      } else if (_entry.kind == WITNESSED) {
        if (_entry.second.length != 0) {
          revert BadEntry();
        }
        _commitment = Codec.hash(Codec.flat(_entry.first), Codec.WITNESSED);
        _batched = true;
      } else {
        revert BadEntry();
      }
      _reached = Codec.hash(_reached, _commitment);
    }
    staged[
      runKey(_machine, _from, _fromQueue, _reached, _reachedQueue, _batched)
    ] = true;
    emit Staged(
      _machine, _from, _fromQueue, _at, _atQueue, _atBatched, _reached,
      _reachedQueue, _batched
    );
  }

  /**
    Where `machine` settles: this chain, this contract, its index. A proof made
    for another settles nothing of it.

    @param _machine The machine's index.

    @return _ `hash(base, machine)`.
  */
  function domain (
    uint256 _machine
  ) public view returns (bytes32) {
    return Codec.hash(base, bytes32(_machine));
  }

  /**
    The word of one machine's step: its kind, its statement, a tag.

    @param _kind The machine's kind.
    @param _statement The machine's statement (`Codec.statement`).

    @return _ Keccak-256 of `kind`, `statement` and `TAG_ONE`, packed.
  */
  function word (
    bytes32 _kind,
    bytes32 _statement
  ) public pure returns (bytes32) {
    return keccak256(abi.encodePacked(_kind, _statement, TAG_ONE));
  }

  /**
    The word of a root over `words`, in order: the words, zeros up to
    `MAX_STEPS` of them, the tag, and the count as the field element `g^n`,
    which is the word with bit `n` set, low byte first.

    @param _words The words, at most `MAX_STEPS` of them.

    @return _ The list's word.
  */
  function list (
    bytes32[] memory _words
  ) public pure returns (bytes32) {
    uint256 n = _words.length;
    uint256 _tail =
      (uint256(uint64(TAG_LIST)) << 192) | (F.swap64(1 << n) << 128);
    bytes memory _buffer = new bytes(32 * MAX_STEPS + 32);
    bytes32 _outOutput;
    assembly ("memory-safe") {
      for {
        let k := 0
      } lt(k, n) {
        k := add(k, 1)
      } {
        mstore(
          add(_buffer, add(32, shl(5, k))),
          mload(add(_words, add(32, shl(5, k))))
        )
      }
      mstore(add(_buffer, add(32, shl(5, MAX_STEPS))), _tail)
      _outOutput := keccak256(add(_buffer, 32), add(shl(5, MAX_STEPS), 16))
    }
    return _outOutput;
  }

  /**
    The public input of a root that proves `steps`, in order, each from the
    configuration it states, and that defers `claim` on the join's bytecode. It
    reads nothing a settlement changes, so a step that does not apply changes
    nothing that was verified.

    @param _steps The steps, from 1 to `MAX_STEPS` of them; reverts with
      `StepCount` or `UnknownMachine` on a bad count or an uncreated machine.
    @param _claim The claim the root defers to the program opening.

    @return _ The public input a verification of the root must have run on.
  */
  function publicInput (
    Step[] calldata _steps,
    uint256[] calldata _claim
  ) public view returns (bytes32) {
    uint256 n = _steps.length;
    if (n == 0 || n > MAX_STEPS) {
      revert StepCount();
    }
    bytes32[] memory _words = new bytes32[](n);
    for (uint256 i = 0; i < n; ++i) {
      Step calldata _step = _steps[i];
      if (_step.machine >= machines.length) {
        revert UnknownMachine();
      }
      _words[i] = word(
        machines[_step.machine].kind,
        Codec.statement(
          domain(_step.machine), _step.before, _step.afterwards,
          _step.consumed
        )
      );
    }

    /*
      The root is a bundle of one node, the bundle of the steps: one shape of
      proof however many steps.
    */
    bytes32[] memory _bundle = new bytes32[](1);
    _bundle[0] = list(_words);
    return Codec.publicInput(iv, list(_bundle), _claim);
  }

  /**
    Why `step` would not apply now: 0 if it would.

    @param _step The step.

    @return _ 0, or the `reason` of `Skipped`.
  */
  function hindrance (
    Step calldata _step
  ) public view returns (uint256) {
    Machine storage m = machines[_step.machine];
    if (m.configuration != _step.before) {
      return 1;
    }
    bool _empty =
      _step.consumed == m.inbox && _step.queue == m.taken && !_step.batched;
    if (
      !_empty &&
      !staged[
        runKey(
          _step.machine, m.inbox, m.taken, _step.consumed, _step.queue,
          _step.batched
        )
      ]
    ) {
      return 2;
    }
    if (
      _step.batched && _step.queue < m.messages &&
      uint256(queue[_step.machine][_step.queue].time) + DEADLINE <
        block.timestamp
    ) {
      return 3;
    }
    return 0;
  }

  /**
    Settle `steps`: move each machine by each step that applies (`hindrance`),
    and skip the rest. `claim` is the claim the root defers to the program
    opening, and `link` the chunks its verification was sent in
    (`Verifier.openCommitted`). The public input is built here, from the steps
    and this contract's own values, so a verification of anything else is not
    found. Each step was proven from its own configuration over its own run, so
    one that applies is sound whatever became of the others.

    @param _steps The steps, as `publicInput` takes them.
    @param _claim The claim the root defers to the program opening.
    @param _link The chunks the verification was sent in; reverts with
      `NotVerified` unless a verification of these steps under them has
      finished, and with `NothingSettled` if no step applies.
  */
  function settle (
    Step[] calldata _steps,
    uint256[] calldata _claim,
    bytes32 _link
  ) external {
    bytes32 _input = publicInput(_steps, _claim);
    if (
      !verifier.verifiedCommitted(
        programId, _input, keccak256(abi.encode(_claim)), _link
      )
    ) {
      revert NotVerified();
    }
    bool _any;
    for (uint256 i = 0; i < _steps.length; ++i) {
      Step calldata _step = _steps[i];
      uint256 _reason = hindrance(_step);
      if (_reason != 0) {
        emit Skipped(_step.machine, _step.before, _reason);
        continue;
      }
      Machine storage m = machines[_step.machine];
      m.configuration = _step.afterwards;
      m.inbox = _step.consumed;
      m.taken = _step.queue;
      _any = true;
      emit Settled(
        _step.machine, _step.before, _step.afterwards, _step.consumed,
        _step.queue, _step.batched
      );
    }
    if (!_any) {
      revert NothingSettled();
    }
  }
}

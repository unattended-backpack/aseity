// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Codec } from "../machine/Codec.sol";
import { F } from "../verifier/F.sol";
import { Verifier, Program } from "../verifier/Verifier.sol";

/**
  One machine's step in a settlement: the configuration it moves to, and the
  inbox accumulator of the messages it has consumed by then.

  @param machine The machine's index in `machines`.
  @param afterwards The hash of the configuration the step moves the machine to.
  @param consumed The inbox accumulator of the messages the machine has consumed
    by the end of the step.
*/
struct Step {
  uint256 machine;
  bytes32 afterwards;
  bytes32 consumed;
}

/// A call names a machine nobody created.
error UnknownMachine ();

/// A settlement names an inbox accumulator the machine's inbox never held.
error UnknownInbox ();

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
    A machine: its kind, where it has been settled to, and its inbox.

    @param kind The machine's kind: the id of the program it runs.
    @param configuration The hash of the machine's configuration, as far as it
      has been settled.
    @param inbox The inbox's accumulator over every message posted to the
      machine, and how many there are.
    @param messages How many messages have been posted to the machine; the index
      the next one takes.
  */
  struct Machine {
    bytes32 kind;
    bytes32 configuration;
    bytes32 inbox;
    uint256 messages;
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
    Message `index` of `machine` was posted: its two strings, whole, and the
    accumulator after it. The log is where a machine's history is read from,
    whoever called and from wherever the bytes came, and the order of the logs
    is the one order of every machine's messages.

    @param machine The machine's index.
    @param index The message's position in the machine's inbox, from zero.
    @param accumulator The machine's inbox accumulator after the message.
    @param first The message's first byte string, as posted.
    @param second The message's second byte string, as posted.
  */
  event Posted (
    uint256 indexed machine,
    uint256 index,
    bytes32 accumulator,
    bytes first,
    bytes second
  );

  /**
    A step of `machine` was settled: its configuration moved from `before` to
    `afterwards`, its inbox consumed up to `inbox`. A machine listed twice in
    one settlement logs once per step.

    @param machine The machine's index.
    @param before The hash of the configuration settled before the step.
    @param afterwards The hash of the configuration the step settled.
    @param inbox The inbox accumulator of the messages consumed by the end of
      the step.
  */
  event Settled (
    uint256 indexed machine,
    bytes32 before,
    bytes32 afterwards,
    bytes32 inbox
  );

  /**
    The steps one root states, at most: the children one bundle of the proof
    tree takes.
  */
  uint256 public constant MAX_STEPS = 16;

  /// The bytes a machine's name holds, at most.
  uint256 public constant MAX_NAME = 64;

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

  /**
    Every value a machine's accumulator has held, the zero word of the empty
    inbox among them.
  */
  mapping (
    uint256 _machine => mapping (
      bytes32 _accumulator => bool _held
    )
  ) public held;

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
        messages: 0
      })
    );
    held[_machine][bytes32(0)] = true;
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

    @return _ The machine's inbox accumulator after the message.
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
    bytes32 _accumulator =
      Codec.hash(m.inbox, Codec.hash(Codec.flat(_first), Codec.flat(_second)));
    m.inbox = _accumulator;
    held[_machine][_accumulator] = true;
    emit Posted(_machine, m.messages++, _accumulator, _first, _second);
    return _accumulator;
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
    The public input of a root that proves `steps`, in order, each from where
    its machine stands, and that defers `claim` on the join's bytecode. A
    machine listed twice takes its second step from where the first left it.

    @param _steps The steps, from 1 to `MAX_STEPS` of them; reverts with
      `StepCount`, `UnknownMachine` or `UnknownInbox` on a bad count, an
      uncreated machine, or an accumulator the machine's inbox never held.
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
      if (!held[_step.machine][_step.consumed]) {
        revert UnknownInbox();
      }
      Machine storage m = machines[_step.machine];
      bytes32 _before = m.configuration;
      for (uint256 j = i; j > 0; --j) {
        if (_steps[j - 1].machine == _step.machine) {
          _before = _steps[j - 1].afterwards;
          break;
        }
      }
      _words[i] = word(
        m.kind,
        Codec.statement(
          domain(_step.machine), _before, _step.afterwards, _step.consumed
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
    Settle `steps`: move each machine to its step's configuration, all of them
    or none. `claim` is the claim the root defers to the program opening, and
    `link` the chunks its verification was sent in (`Verifier.openCommitted`).
    The public input is built here, from this contract's own values, so a
    verification of anything else is not found. A machine only ever extends the
    accumulator it has consumed, by the commitment of each message it takes, so
    an accumulator its inbox held means the messages consumed are the ones
    posted, in order.

    @param _steps The steps, as `publicInput` takes them.
    @param _claim The claim the root defers to the program opening.
    @param _link The chunks the verification was sent in; reverts with
      `NotVerified` unless a verification of these steps under them has
      finished.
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
    for (uint256 i = 0; i < _steps.length; ++i) {
      Machine storage m = machines[_steps[i].machine];
      emit Settled(
        _steps[i].machine, m.configuration, _steps[i].afterwards,
        _steps[i].consumed
      );
      m.configuration = _steps[i].afterwards;
    }
  }
}


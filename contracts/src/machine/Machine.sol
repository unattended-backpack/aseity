// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Verifier, Program } from "../verifier/Verifier.sol";
import { Codec } from "./Codec.sol";

/// A settlement names an inbox accumulator the inbox never held.
error UnknownInbox ();

/// No verification of the step a settlement names has finished.
error NotVerified ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Machine
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The machine on L1: its inbox and its settled configuration.

  Anyone posts a message, a Brainfuck program and the input it reads, as
  calldata. The inbox hashes each of the two as the bytes they are
  (`Codec.flat`) and chains the hash of the two digests into its accumulator:
  the order of posting is the order the machine consumes messages in. It builds
  no tree and reads no byte: the proof that consumes a message decodes it and
  builds the trees the machine reads, from the bytes the digests bind. Anyone
  settles a step: a root of the proof tree (`crates/tree`), verified by
  `verifier` against the program this contract was deployed for, stating that
  the machine went from the configuration settled here to another, having
  consumed the inbox up to an accumulator the inbox held.

  Nothing here has an owner, and nothing depends on who calls: every value that
  decides a settlement is this contract's own. The verifier does not check a
  program's commitment against a bytecode; whoever relies on this contract
  checks `iv`, `logBytecode`, `programRoot` and `programRate` once, against the
  guest they expect.

  @custom:date December 9th, 2026.
*/
contract Machine {

  /**
    Message `index` was posted: its two streams, whole, and the accumulator
    after it. The log is where the machine's history is read from, whoever
    called and from wherever the bytes came.

    @param index The message's position in the inbox, from zero.
    @param accumulator The inbox accumulator after the message.
    @param program The message's Brainfuck program, as posted.
    @param input The message's input stream, as posted.
  */
  event Posted (
    uint256 indexed index,
    bytes32 accumulator,
    bytes program,
    bytes input
  );

  /**
    A step was settled: the configuration moved from `before` to `afterwards`,
    the inbox consumed up to `inbox`.

    @param before The hash of the configuration settled before the step.
    @param afterwards The hash of the configuration the step settled.
    @param inbox The inbox accumulator of the messages consumed by the end of
      the step.
  */
  event Settled (
    bytes32 indexed before,
    bytes32 indexed afterwards,
    bytes32 inbox
  );

  /// The verifier whose finished verifications settle steps here.
  Verifier public immutable verifier;

  /**
    The program every settled proof ran: the proof tree's one guest, by its
    commitment.
  */
  bytes32 public immutable iv;

  /// The program's log size in instructions.
  uint256 public immutable logBytecode;

  /// The level-0 Merkle root of the program's stacked bytecode.
  bytes32 public immutable programRoot;

  /**
    The program's `logInvRate`: its bytecode is committed at rate
    `2^-programRate`.
  */
  uint256 public immutable programRate;

  /// `verifier.programId` of those four.
  bytes32 public immutable programId;

  /**
    Where a statement is settled: this chain and this contract. A proof made for
    another settles nothing here.
  */
  bytes32 public immutable domain;

  /// The hash of the machine's configuration, as far as it has been settled.
  bytes32 public configuration;

  /// The inbox's accumulator over every message posted, and how many there are.
  bytes32 public inbox;

  /// How many messages have been posted; the index the next one takes.
  uint256 public messages;

  /**
    Every value the accumulator has held, the zero word of the empty inbox among
    them.
  */
  mapping (
    bytes32 _accumulator => bool _held
  ) public held;

  /**
    Binds the machine to `verifier_` and the program, computes `programId` and
    `domain`, and starts from `Codec.genesis()` with the empty inbox held.

    @param _verifier_ The verifier that settles steps.
    @param _program The program every settled proof must have run, by its
      commitment.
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
    domain = Codec.domain(block.chainid, address(this));
    configuration = Codec.genesis();
    held[bytes32(0)] = true;
  }

  /**
    Post a message: `program` is Brainfuck source, every byte that is no command
    a no-op, and `input` what its `,` reads. Each is at most `Codec.MAX_BYTES`
    long.

    @param _program The message's Brainfuck source.
    @param _input The input the program's `,` reads.

    @return _ The inbox accumulator after the message.
  */
  function post (
    bytes calldata _program,
    bytes calldata _input
  ) public returns (bytes32) {
    bytes32 _accumulator =
      Codec.hash(inbox, Codec.hash(Codec.flat(_program), Codec.flat(_input)));
    inbox = _accumulator;
    held[_accumulator] = true;
    emit Posted(messages++, _accumulator, _program, _input);
    return _accumulator;
  }

  /**
    The public input of a root that proves the machine went from the settled
    configuration to `afterwards`, the inbox consumed up to `consumed`, and that
    defers `claim` on the program's bytecode.

    @param _afterwards The hash of the configuration after the step.
    @param _consumed The inbox accumulator the step has consumed up to.
    @param _claim The claim the root defers to the program opening.

    @return _ The public input a verification must have run on.
  */
  function publicInput (
    bytes32 _afterwards,
    bytes32 _consumed,
    uint256[] calldata _claim
  ) public view returns (bytes32) {
    return Codec.publicInput(
      iv, Codec.statement(domain, configuration, _afterwards, _consumed), _claim
    );
  }

  /**
    Settle a step: move the configuration to `afterwards`. `consumed` is the
    inbox accumulator of the messages the machine has consumed by then, `claim`
    the claim the root defers to the program opening, and `link` the chunks its
    verification was sent in (`Verifier.openCommitted`). The statement is built
    here, from this contract's domain, its settled configuration and its
    program, so a verification of anything else is not found. The machine only
    ever extends the accumulator it has consumed, by the commitment of each
    message it takes, so an accumulator the inbox held means the messages
    consumed are the ones posted, in order.

    @param _afterwards The hash of the configuration after the step.
    @param _consumed The inbox accumulator the step has consumed up to; reverts
      with `UnknownInbox` unless the inbox held it.
    @param _claim The claim the root defers to the program opening.
    @param _link The chunks the verification was sent in; reverts with
      `NotVerified` unless a verification of this statement under them has
      finished.
  */
  function settle (
    bytes32 _afterwards,
    bytes32 _consumed,
    uint256[] calldata _claim,
    bytes32 _link
  ) external {
    if (!held[_consumed]) {
      revert UnknownInbox();
    }
    bytes32 _before = configuration;
    bytes32 _input = publicInput(_afterwards, _consumed, _claim);
    if (
      !verifier.verifiedCommitted(
        programId, _input, keccak256(abi.encode(_claim)), _link
      )
    ) {
      revert NotVerified();
    }
    configuration = _afterwards;
    emit Settled(_before, _afterwards, _consumed);
  }
}


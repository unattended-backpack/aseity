// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Codec } from "../machine/Codec.sol";
import { F } from "../verifier/F.sol";
import { Verifier, Program } from "../verifier/Verifier.sol";
import { Judge } from "./Judge.sol";
import { Exit, Opening, Outbox } from "./Outbox.sol";
import { Uploads } from "./Uploads.sol";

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
*/
struct Step {
  uint256 machine;
  bytes32 before;
  bytes32 afterwards;
  bytes32 consumed;
  uint256 queue;
}

/**
  A fact a settlement states: that the fact program `program` made `fact`
  (`crates/hub`, `guests/app_fact_main.py`). A fact is about no machine and no
  history: it holds of its program wherever it is read.

  @param program The fact program's id: the hash of its rows, as a kind is.
  @param fact The 32 bytes the program made, whose meaning is the program's.
*/
struct Fact {
  bytes32 program;
  bytes32 fact;
}

/**
  One list of a settlement's tree on the way from a part up to the tree's top
  (`Hub.applyPart`): the list's words, with the part's own places left for the hub
  to fill.

  @param words The list's words, at most `FANOUT`; what stands at the part's
    places is overwritten.
  @param place Where the part's words go: at the lowest list, the first of the
    part's top words; above it, the one word of the list below.
*/
struct Level {
  bytes32[] words;
  uint256 place;
}

/// A call names a machine nobody created.
error UnknownMachine ();

/// A batch is posted over an upload that is not closed, or was posted already.
error UnknownUpload ();

/// No step of a settlement applied.
error NothingSettled ();

/// A settlement's openings are not one for each step, or an applied step's
/// opening does not hash to where it moves its machine, or does not publish
/// exactly the exits its outbox gained (`Opening`).
error BadOpening ();

/// A machine's name is empty, or longer than `MAX_NAME` bytes.
error BadName ();

/// No verification of the steps a settlement names has finished.
error NotVerified ();

/// A settlement lists no step and no fact.
error StepCount ();

/**
  A settlement's shape is no tree over its steps and facts: a byte of no kind, a
  list of more entries than stand ready or of more than `FANOUT`, or anything
  but one tree left at the end with every step and fact taken.
*/
error BadShape ();

/// A fact is checked against a set of facts no settlement stated, or off it.
error UnknownFacts ();

/**
  A part is applied under a tree no verification landed, or its levels do not
  lead from its words to that tree.
*/
error NotLanded ();

/// A message is posted to a machine by an account that did not create it.
error NotCreator ();

/// A settlement states the fact of a batch nobody posted.
error UnknownBatch ();

/// A verdict contrary to the one a batch already has: the first one stands.
error Contrary ();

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
  name for people to know it by, which only the `Created` log keeps. Its
  creator alone posts a message to it: two byte strings, whose meaning is its
  kind's, as calldata, with the L1 account it is from and the wei the creator
  holds for it. A machine of the standard is created by its vault
  (`MachineVault`), which anyone calls, with ether or without. The machine's
  inbox hashes each stream as the bytes they are (`Codec.flat`) and chains a
  commitment to the message into its accumulator: the order of posting is the
  order the machine consumes its messages in.

  Messages reach a machine two ways, both through its queue. Its creator posts
  one, on L1; and anyone posts a batch of entries (`postMessages`), uploaded
  first, whose marker joins the queue of each machine it holds entries for. A
  settlement consumes the queue from where the machine's last step ended, in
  its order, and folds the verdict of every batch whose marker it crosses: a
  step consumes nothing the queue does not hold.

  Anyone settles: one root of the hub's proof tree, verified by `verifier`
  against the one program this contract was deployed for, which is the tree's
  join and is no machine's kind. The root states a tree of words: a step for
  each of any number of machines, and any number of facts, in lists of up to
  `FANOUT` nested to any depth. Beneath it, each kind's proofs were verified
  by the join, which read the kind's rows, hashed them to the id a machine
  names, and answered for them itself. So this contract verifies one proof of
  one program whatever the kinds are and however many there are, and never
  learns a kind's bytecode.

  A tree that fits one transaction settles by one call (`settleTree`). A wider
  one lands first: its verification is checked against the tree's top word
  alone, which is kept (`land`). Its steps and facts then apply in parts, each
  any run of neighbouring subtrees with the words that lead from it to the top
  (`applyPart`), in as many transactions as they take. Each step applies or is
  skipped on its own, as in one call, so a tree applied in part is a tree some
  of whose steps were skipped: a part applied twice skips every step the second
  time, and a part never sent leaves its machines for a later root. The width
  of a settlement is bounded by nothing here.

  A fact is what a fact program's proof made, stated by the join of any number
  of such proofs, in any order and under any root: facts do not depend on one
  another, so whoever bundles them bundles them as they come, and two bundles
  made apart are settled together as they are. A settlement keeps its facts as
  the root of a Merkle tree (`factSets`) and logs each (`Stated`). Any contract,
  a machine or not, checks a fact against it (`isFact`), or has it recorded once
  for good (`record`, `holds`). A fact says only that its program made it: what
  it authorizes, and that it is used once, is for the program and the contract
  that reads it to bind (`FactVault` shows how).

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
    Machine `machine` was created, of kind `kind`, by `creator`, from the
    configuration of hash `genesis`. The name is kept here and nowhere else.
    The creator alone posts to the machine: on the standard, its vault.

    @param machine The machine's index.
    @param kind The machine's kind: the id of the program it runs.
    @param creator The contract or account that created it.
    @param genesis The hash of the configuration the machine starts from.
    @param name The machine's name, for people to know it by.
  */
  event Created (
    uint256 indexed machine,
    bytes32 indexed kind,
    address indexed creator,
    bytes32 genesis,
    string name
  );

  /**
    Message `index` of `machine` was posted to its queue: its bytes, whole,
    and what the inbox commits to of it. The queue's messages are
    consumed in the order of these logs.

    @param machine The machine's index.
    @param index The message's position in the machine's queue, from zero.
    @param commitment What the inbox commits to of the message.
    @param origin The L1 account the creator posted the message for.
    @param value The wei the creator holds for the message.
    @param message The message's bytes, as posted.
  */
  event Posted (
    uint256 indexed machine,
    uint256 index,
    bytes32 commitment,
    address origin,
    uint256 value,
    bytes message
  );

  /**
    A step of `machine` was settled: its configuration moved from `before` to
    `afterwards`, consuming the queue from where the last step ended to
    `inbox` and `queue`. A machine listed twice in one settlement logs once per
    step.

    @param machine The machine's index.
    @param before The hash of the configuration settled before the step.
    @param afterwards The hash of the configuration the step settled.
    @param inbox The inbox accumulator of the messages consumed by the end of
      the step.
    @param queue The first queued message left unconsumed.
  */
  event Settled (
    uint256 indexed machine,
    bytes32 before,
    bytes32 afterwards,
    bytes32 inbox,
    uint256 queue
  );

  /**
    A settlement moved `machine` to the configuration `configuration`, which
    opens to these words (`Opening`): what the machine holds and owes, for
    anyone to read from the chain.

    @param machine The machine's index.
    @param configuration The configuration's hash.
    @param app The kind's own word.
    @param inbox The inbox word.
    @param held The wei deposited and not paid out.
    @param outbox The root of the outbox.
    @param exits How many exits the outbox holds.
    @param escrow The escrow's word.
    @param posted The posted part's word.
  */
  event Opened (
    uint256 indexed machine,
    bytes32 configuration,
    bytes32 app,
    bytes32 inbox,
    uint256 held,
    bytes32 outbox,
    uint256 exits,
    bytes32 escrow,
    bytes32 posted
  );

  /**
    A settlement took exit `index` into `machine`'s outbox: a call the machine
    makes on L1, which anyone executes through its vault.

    @param machine The machine's index.
    @param index The exit's index in the outbox.
    @param to The account it calls, as a word.
    @param value The wei it sends.
    @param origin The account inside the machine it is from.
    @param owner The account that may give it up, as a word.
    @param data The data it calls with.
  */
  event Owed (
    uint256 indexed machine,
    uint256 indexed index,
    bytes32 to,
    uint256 value,
    bytes32 origin,
    bytes32 owner,
    bytes data
  );

  /**
    A settlement stated that program `program` made `fact`: entry `index` of the
    set of facts of Merkle root `root`.

    @param program The fact program's id.
    @param fact The fact.
    @param root The set's root, which `isFact` checks against.
    @param index The fact's place in the set.
  */
  event Stated (
    bytes32 indexed program,
    bytes32 fact,
    bytes32 indexed root,
    uint256 index
  );

  /**
    A verification of a tree of top word `top` was checked: its parts may apply
    (`applyPart`).

    @param top The tree's top word (`tree`).
  */
  event Landed (
    bytes32 indexed top
  );

  /**
    The configuration `configuration` of `machine` was pinned (`pin`).

    @param machine The machine's index.
    @param configuration The configuration's hash.
  */
  event Pinned (
    uint256 indexed machine,
    bytes32 configuration
  );

  /**
    That program `program` made `fact` was recorded for good (`record`).

    @param program The fact program's id.
    @param fact The fact.
  */
  event Recorded (
    bytes32 indexed program,
    bytes32 fact
  );

  /**
    A verified step of `machine` did not apply, for `reason`: 1, the machine
    stands elsewhere than `before`; 2, its run is not the queue's from where the
    machine's last step ended; 6, it crosses a batch with no verdict yet; 7, it
    crosses more batches than `MAX_STEP_BATCHES`. (Reasons 3 to 5 were of runs
    the hub no longer takes.)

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
    Machine `machine` takes kind `k + 1` of message from `programs[k]`, for
    ever.

    @param machine The machine's index.
    @param programs Its credential programs, kind 1 first.
  */
  event Programs (
    uint256 indexed machine,
    bytes32[] programs
  );

  /**
    A batch of messages was posted (`postMessages`).

    @param batch The batch's id.
    @param poster Who posted it.
    @param upload The upload it closed.
    @param fingerprint The upload's fingerprint.
    @param length The aggregate's length in bytes.
    @param header The hash of the aggregate's deferred claim.
    @param word The aggregate word the hub computed.
    @param entries The entries hash.
    @param count How many entries it holds.
    @param headerCells The deferred claim itself, which anyone who lands the
      batch needs beside the uploaded proof: the proof's public input commits
      to it.
  */
  event Messages (
    bytes32 indexed batch,
    address indexed poster,
    bytes32 upload,
    bytes32 fingerprint,
    uint256 length,
    bytes32 header,
    bytes32 word,
    bytes32 entries,
    uint256 count,
    bytes headerCells
  );

  /**
    Batch `batch` put its marker at place `index` of machine `machine`'s queue.

    @param machine The machine's index.
    @param index The marker's place.
    @param commitment What the inbox commits to of it.
    @param batch The batch's id.
    @param entries The machine's running entries hash over the batch.
  */
  /**
    Batch `batch` got its verdict: `ACCEPTED` by a settlement that stated its
    batch fact, or `REJECTED`.

    @param batch The batch's id.
    @param verdict The verdict.
  */
  event Verdict (
    bytes32 indexed batch,
    uint8 verdict
  );

  event Marker (
    uint256 indexed machine,
    uint256 index,
    bytes32 commitment,
    bytes32 batch,
    bytes32 entries
  );

  /**
    The words one list of a settlement's tree holds, at most: the children one
    bundle of the proof tree takes.
  */
  uint256 public constant FANOUT = 16;

  /**
    The program a settlement's fact names to state a batch fact
    (`docs/posted-standard.md`, "Batch fact"): the fact is then the batch id,
    and its word the batch fact this contract recorded for it. No program's id,
    a hash of its rows, is this.
  */
  bytes32 public constant BATCH_FACT = "hub/batch";

  /// A batch's verdicts: its aggregate verified over its bytes, or refused.
  uint8 public constant ACCEPTED = 1;
  uint8 public constant REJECTED = 2;

  /**
    The most batches one step's range crosses: the walk over them stays well
    under the gas cap.
  */
  uint256 public constant MAX_STEP_BATCHES = 32;

  /// A byte of a settlement's shape: the next step's word.
  uint8 public constant SHAPE_STEP = 0;

  /// A byte of a settlement's shape: the next fact's word.
  uint8 public constant SHAPE_FACT = 1;

  /**
    A byte of a settlement's shape at least this is a list of the last
    `byte - SHAPE_LIST + 1` words made, which it replaces with the list's word.
  */
  uint8 public constant SHAPE_LIST = 2;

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

  /// The tag that ends the hash of a fact's word (see `TAG_ONE`).
  bytes16 private constant TAG_FACT = "hub/fact";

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

  /// Where posted batches' aggregates are uploaded: deployed by this contract.
  Uploads public immutable uploads;

  /**
    The L1 judge of posted batches, deployed by this contract: it alone
    records a verdict here besides a landing (`record`).
  */
  Judge public immutable judge;

  /// Every machine created, by index.
  Machine[] public machines;

  /// How many exits each machine's outbox holds where it is settled: all of
  /// them published (`Owed`).
  mapping (
    uint256 _machine => uint256 _exits
  ) public exitCount;

  /// Every machine's queue, by position.
  mapping (
    uint256 _machine => mapping (
      uint256 _index => Queued _queued
    )
  ) public queue;

  /// The batch posted over each upload, by upload id, or zero for none.
  mapping (
    bytes32 _upload => bytes32 _batch
  ) public batchOf;

  /**
    The program each machine takes each kind of message from, fixed at its
    creation (`createWithPrograms`), or zero.
  */
  mapping (
    uint256 _machine => mapping (
      uint256 _kind => bytes32 _program
    )
  ) public programOf;

  /**
    The batch fact each posted batch of messages waits for
    (`docs/posted-standard.md`, "Batch fact"), by batch id: what a node that
    verified its aggregate over exactly its bytes states.
  */
  mapping (
    bytes32 _batch => bytes32 _fact
  ) public batchFacts;

  /// Each batch's verdict, `ACCEPTED` or `REJECTED`, or zero while it has none.
  mapping (
    bytes32 _batch => uint8 _verdict
  ) public verdicts;

  /**
    Each machine's verdict chain as far as it has been settled: the running
    `vacc` over every batch whose marker it has consumed, in order, from zero
    at its creation (`docs/posted-standard.md`, "Verdict chain").
  */
  mapping (
    uint256 _machine => bytes32 _vacc
  ) public vaccs;

  /// The batch whose marker stands at each queue position, or zero.
  mapping (
    uint256 _machine => mapping (
      uint256 _index => bytes32 _batch
    )
  ) public batchAt;

  /**
    Every set of facts a settlement stated: the Merkle root of their words
    (`factRoot`), to how many there are.
  */
  mapping (
    bytes32 _root => uint256 _count
  ) public factSets;

  /// The facts recorded for good (`record`), by word (`factWord`).
  mapping (
    bytes32 _word => bool _held
  ) public recorded;

  /// The trees whose verification landed (`land`), by top word.
  mapping (
    bytes32 _top => bool _landed
  ) public landed;

  /// Every machine's creator, by index: the one account that posts to it.
  mapping (
    uint256 _machine => address _creator
  ) public creators;

  /**
    The configurations pinned (`pin`): a machine stood at each when it was
    pinned.
  */
  mapping (
    uint256 _machine => mapping (
      bytes32 _configuration => bool _pinned
    )
  ) public pinned;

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
    uploads = new Uploads();
    judge = new Judge();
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
  ) public returns (uint256) {
    if (bytes(_name).length == 0 || bytes(_name).length > MAX_NAME) {
      revert BadName();
    }
    uint256 _machine = machines.length;
    creators[_machine] = msg.sender;
    machines.push(Machine({
        kind: _kind,
        configuration: _genesis,
        inbox: 0,
        messages: 0,
        taken: 0
      })
    );
    emit Created(_machine, _kind, msg.sender, _genesis, _name);
    return _machine;
  }

  /**
    `create`, with the program the machine takes each kind of message from,
    fixed now and forever (`docs/posted-standard.md`, "Message"): `programs[k]`
    for kind `k + 1`. A posted entry of a kind must be made by its program
    (`Uploads.appendEntry`); a bad program means a new machine.

    @param _kind As `create`.
    @param _genesis As `create`.
    @param _name As `create`.
    @param _programs The credential programs, kind 1 first; none is zero.

    @return _machine The new machine's index.
  */
  function createWithPrograms (
    bytes32 _kind,
    bytes32 _genesis,
    string calldata _name,
    bytes32[] calldata _programs
  ) external returns (uint256 _machine) {
    _machine = create(_kind, _genesis, _name);
    for (uint256 k = 0; k < _programs.length; ++k) {
      if (_programs[k] == 0) {
        revert BadShape();
      }
      programOf[_machine][k + 1] = _programs[k];
    }
    emit Programs(_machine, _programs);
  }

  /**
    How many machines have been created.

    @return _ The length of `machines`.
  */
  function count () external view returns (uint256) {
    return machines.length;
  }

  /**
    Post a message to `machine` for `origin`, holding `value` wei for it: a
    string of bytes at most `Codec.MAX_BYTES` long, which the hub keeps and
    never reads; what it means is the machine's. Only the machine's
    creator posts, which for a machine of the standard is its vault
    (`MachineVault`): the hub believes the origin and the value the creator
    gives, and holds no ether itself. The inbox commits to

      H(flat(message), H(origin, value))

    which no batch's marker can be (`Posted.marker`).

    @param _machine The machine's index; reverts with `UnknownMachine` unless it
      was created, and with `NotCreator` unless the caller created it.
    @param _origin The L1 account the message is from.
    @param _value The wei held for the message.
    @param _message The message's bytes.

    @return _ What the inbox commits to of the message.
  */
  function post (
    uint256 _machine,
    address _origin,
    uint256 _value,
    bytes calldata _message
  ) public returns (bytes32) {
    if (_machine >= machines.length) {
      revert UnknownMachine();
    }
    if (msg.sender != creators[_machine]) {
      revert NotCreator();
    }
    Machine storage m = machines[_machine];
    bytes32 _commitment = queued(_origin, _value, _message);
    uint256 _index = m.messages++;
    queue[_machine][_index] =
      Queued({ commitment: _commitment, time: uint64(block.timestamp) });
    emit Posted(
      _machine, _index, _commitment, _origin, _value, _message
    );
    return _commitment;
  }

  /**
    What the inbox commits to of a queued message.

    @param _origin The L1 account the message is from.
    @param _value The wei held for it.
    @param _message The message's bytes.

    @return _ `H(flat(message), H(origin, value))`.
  */
  function queued (
    address _origin,
    uint256 _value,
    bytes calldata _message
  ) public pure returns (bytes32) {
    return Codec.hash(
      Codec.flat(_message),
      Codec.hash(bytes32(uint256(uint160(_origin))), bytes32(_value))
    );
  }

  /**
    Pin `machine`'s current configuration, so that what is read from it (an
    exit, a fact about the machine) can be checked after the machine moves on.
    Anyone pins.

    @param _machine The machine's index; reverts with `UnknownMachine` unless it
      was created.

    @return _ The configuration pinned.
  */
  function pin (
    uint256 _machine
  ) external returns (bytes32) {
    if (_machine >= machines.length) {
      revert UnknownMachine();
    }
    bytes32 _configuration = machines[_machine].configuration;
    if (!pinned[_machine][_configuration]) {
      pinned[_machine][_configuration] = true;
      emit Pinned(_machine, _configuration);
    }
    return _configuration;
  }

  /**
    The configuration `machine` stands at: where its last settlement took it,
    or its genesis. A withdrawal reads it without a pin.

    @param _machine The machine's index; reverts with `UnknownMachine` unless it
      was created.

    @return _ Its current configuration.
  */
  function configurationOf (
    uint256 _machine
  ) external view returns (bytes32) {
    if (_machine >= machines.length) {
      revert UnknownMachine();
    }
    return machines[_machine].configuration;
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
    The word of a list of `words`, in order: the words, zeros up to `FANOUT` of
    them, the tag, and the count as the field element `g^n`, which is the word
    with bit `n` set, low byte first.

    @param _words The words, at most `FANOUT` of them.

    @return _ The list's word.
  */
  function list (
    bytes32[] memory _words
  ) public pure returns (bytes32) {
    uint256 n = _words.length;
    uint256 _tail =
      (uint256(uint64(TAG_LIST)) << 192) | (F.swap64(1 << n) << 128);
    bytes memory _buffer = new bytes(32 * FANOUT + 32);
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
      mstore(add(_buffer, add(32, shl(5, FANOUT))), _tail)
      _outOutput := keccak256(add(_buffer, 32), add(shl(5, FANOUT), 16))
    }
    return _outOutput;
  }

  /**
    The word of the fact that program `program` made `fact`: its id, the fact,
    a tag, as a fact node publishes it.

    @param _program The fact program's id.
    @param _fact The fact.

    @return _ Keccak-256 of `program`, `fact` and `TAG_FACT`, packed.
  */
  function factWord (
    bytes32 _program,
    bytes32 _fact
  ) public pure returns (bytes32) {
    return keccak256(abi.encodePacked(_program, _fact, TAG_FACT));
  }

  /**
    The word a tree's fact leaf stands for: a fact node's (`factWord`), or,
    under `BATCH_FACT`, the batch fact recorded for the batch it names.

    @param _fact The fact; reverts with `UnknownBatch` on a batch nobody posted.

    @return _ The leaf's word.
  */
  function _leafWord (
    Fact memory _fact
  ) private view returns (bytes32) {
    if (_fact.program != BATCH_FACT) {
      return factWord(_fact.program, _fact.fact);
    }
    bytes32 _word = batchFacts[_fact.fact];
    if (_word == 0) {
      revert UnknownBatch();
    }
    return _word;
  }

  /**
    The judge's verdict on batch `batch` (`Judge`): exclusive with every other,
    as `_judge` keeps it.

    @param _batch The batch's id.
    @param _verdict `ACCEPTED` or `REJECTED`; reverts with `NotCreator` unless
      the judge sends it.
  */
  function record (
    bytes32 _batch,
    uint8 _verdict
  ) external {
    if (msg.sender != address(judge)) {
      revert NotCreator();
    }
    _judge(_batch, _verdict);
  }

  /**
    Give batch `batch` the verdict `verdict`, unless it has it already. The
    first verdict stands: a contrary one reverts with `Contrary`.

    @param _batch The batch's id.
    @param _verdict `ACCEPTED` or `REJECTED`.
  */
  function _judge (
    bytes32 _batch,
    uint8 _verdict
  ) internal {
    uint8 _had = verdicts[_batch];
    if (_had == _verdict) {
      return;
    }
    if (_had != 0) {
      revert Contrary();
    }
    verdicts[_batch] = _verdict;
    emit Verdict(_batch, _verdict);
  }

  /**
    The word of `step`, from this contract's own values: the kind and domain of
    the machine it names, and the span it states.

    @param _step The step; reverts with `UnknownMachine` on an uncreated machine.

    @return _ The step's word.
  */
  function stepWord (
    Step calldata _step
  ) external view returns (bytes32) {
    return _stepWord(_step);
  }

  /**
    `stepWord`, over memory.

    @param _step The step.

    @return _ The step's word.
  */
  function _stepWord (
    Step memory _step
  ) private view returns (bytes32) {
    if (_step.machine >= machines.length) {
      revert UnknownMachine();
    }
    return word(
      machines[_step.machine].kind,
      Codec.statement(
        domain(_step.machine), _step.before, _step.afterwards, _step.consumed
      )
    );
  }

  /**
    The word of the tree `shape` builds over `steps` and `facts`. The shape is
    read a byte at a time, as a stack machine: `SHAPE_STEP` pushes the next
    step's word, `SHAPE_FACT` the next fact's, and a byte `b` of at least
    `SHAPE_LIST` pops the last `b - SHAPE_LIST + 1` words and pushes their list's
    word. It must take every step and every fact, in their order, and leave one
    word: the tree's.

    @param _steps The steps.
    @param _facts The facts.
    @param _shape The shape; reverts with `BadShape` if it is none.

    @return _ The tree's word.
  */
  function tree (
    Step[] calldata _steps,
    Fact[] calldata _facts,
    bytes calldata _shape
  ) external view returns (bytes32) {
    return _tree(_steps, _facts, _shape);
  }

  /**
    `tree`, over memory.

    @param _steps The steps.
    @param _facts The facts.
    @param _shape The shape.

    @return _ The tree's word.
  */
  function _tree (
    Step[] memory _steps,
    Fact[] memory _facts,
    bytes memory _shape
  ) private view returns (bytes32) {
    bytes32[] memory _words = _forest(_steps, _facts, _shape);
    if (_words.length != 1) {
      revert BadShape();
    }
    return _words[0];
  }

  /**
    The words `shape` leaves over `steps` and `facts`, read as `tree` reads it
    but leaving any number of trees side by side: a part's (`applyPart`).

    @param _steps The steps.
    @param _facts The facts.
    @param _shape The shape; reverts with `BadShape` unless it takes every step
      and every fact and leaves at least one word.

    @return _ The words left, in order.
  */
  function _forest (
    Step[] memory _steps,
    Fact[] memory _facts,
    bytes memory _shape
  ) private view returns (bytes32[] memory) {
    if (_steps.length + _facts.length == 0) {
      revert StepCount();
    }
    bytes32[] memory _stack = new bytes32[](_shape.length);
    uint256 _top;
    uint256 _step;
    uint256 _fact;
    for (uint256 i = 0; i < _shape.length; ++i) {
      uint8 _b = uint8(_shape[i]);
      if (_b == SHAPE_STEP) {
        if (_step == _steps.length) {
          revert BadShape();
        }
        _stack[_top++] = _stepWord(_steps[_step++]);
      } else if (_b == SHAPE_FACT) {
        if (_fact == _facts.length) {
          revert BadShape();
        }
        _stack[_top++] = _leafWord(_facts[_fact]);
        ++_fact;
      } else {
        uint256 n = uint256(_b) - SHAPE_LIST + 1;
        if (n > FANOUT || n > _top) {
          revert BadShape();
        }
        bytes32[] memory _words = new bytes32[](n);
        for (uint256 k = 0; k < n; ++k) {
          _words[k] = _stack[_top - n + k];
        }
        _top -= n;
        _stack[_top++] = list(_words);
      }
    }
    if (_top == 0 || _step != _steps.length || _fact != _facts.length) {
      revert BadShape();
    }
    assembly ("memory-safe") {
      mstore(_stack, _top)
    }
    return _stack;
  }

  /**
    The public input of a root that proves the tree `shape` builds over `steps`
    and `facts`, each step from the configuration it states, and that defers
    `claim` on the join's bytecode. The root is a bundle of one node, the tree:
    one shape of proof however wide the tree. It reads nothing a settlement
    changes, so a step that does not apply changes nothing that was verified.

    @param _steps The steps.
    @param _facts The facts.
    @param _shape The tree's shape (`tree`).
    @param _claim The claim the root defers to the program opening.

    @return _ The public input a verification of the root must have run on.
  */
  function publicInputTree (
    Step[] calldata _steps,
    Fact[] calldata _facts,
    bytes calldata _shape,
    uint256[] calldata _claim
  ) external view returns (bytes32) {
    return _publicInput(_steps, _facts, _shape, _claim);
  }

  /**
    `publicInputTree`, over memory.

    @param _steps The steps.
    @param _facts The facts.
    @param _shape The shape.
    @param _claim The claim.

    @return _ The public input.
  */
  function _publicInput (
    Step[] memory _steps,
    Fact[] memory _facts,
    bytes memory _shape,
    uint256[] memory _claim
  ) private view returns (bytes32) {
    return _publicInputOf(_tree(_steps, _facts, _shape), _claim);
  }

  /**
    The public input of a root over the tree of top word `top`: the root is a
    bundle of that one word.

    @param _top The tree's top word.
    @param _claim The claim the root defers to the program opening.

    @return _ The public input.
  */
  function _publicInputOf (
    bytes32 _top,
    uint256[] memory _claim
  ) private view returns (bytes32) {
    bytes32[] memory _root = new bytes32[](1);
    _root[0] = _top;
    return Codec.publicInput(iv, list(_root), _claim);
  }

  /**
    Why `step` would not apply now: 0 if it would.

    @param _step The step.

    @return _reason 0, or the `reason` of `Skipped`.
  */
  function hindrance (
    Step calldata _step
  ) external view returns (uint256 _reason) {
    (_reason, , ) = _hindrance(_step);
  }

  /**
    `hindrance`, over memory.

    @param _step The step.

    @return _reason 0, or the `reason` of `Skipped`.
    @return _inbox The queue's accumulator once the step applies: what the
      machine's next run starts from.
    @return _vacc The machine's verdict chain once the step applies.
  */
  function _hindrance (
    Step memory _step
  ) private view returns (uint256 _reason, bytes32 _inbox, bytes32 _vacc) {
    Machine storage m = machines[_step.machine];
    if (m.configuration != _step.before) {
      return (1, _step.consumed, vaccs[_step.machine]);
    }
    return _queueRun(_step.machine, m, _step.consumed, _step.queue);
  }

  /**
    Whether the queue's own run takes `machine` from where it stands to the
    inbox word `consumed` at queue position `position`: the queued messages
    between, chained in their order into the accumulator `acc`, and the
    verdicts of the batches whose markers stand among them chained on into the
    machine's running `vacc` (`docs/posted-standard.md`, "Verdict chain"). The
    inbox word is `inboxWord(acc, vacc)`.

    @param _machine The machine's index.
    @param m The machine.
    @param _consumed The inbox word the run must reach.
    @param _position The queue position it must reach.

    @return _reason 0 if it does, 2 if it does not, 6 if a batch it crosses has
      no verdict yet, 7 if it crosses more than `MAX_STEP_BATCHES` batches.
    @return _acc The accumulator at `position`.
    @return _vacc The verdict chain at `position`.
  */
  function _queueRun (
    uint256 _machine,
    Machine storage m,
    bytes32 _consumed,
    uint256 _position
  ) private view returns (uint256 _reason, bytes32 _acc, bytes32 _vacc) {
    _vacc = vaccs[_machine];
    if (_position < m.taken || _position > m.messages) {
      return (2, _consumed, _vacc);
    }
    _acc = m.inbox;
    uint256 _crossed;
    for (uint256 q = m.taken; q < _position; ++q) {
      _acc = Codec.hash(_acc, queue[_machine][q].commitment);
      bytes32 _batch = batchAt[_machine][q];
      if (_batch != 0) {
        uint8 _verdict = verdicts[_batch];
        if (_verdict == 0) {
          return (6, _acc, _vacc);
        }
        if (++_crossed > MAX_STEP_BATCHES) {
          return (7, _acc, _vacc);
        }
        _vacc = keccak256(abi.encodePacked(_vacc, _batch, uint256(_verdict)));
      }
    }
    if (inboxWord(_acc, _vacc) != _consumed) {
      return (2, _acc, _vacc);
    }
    return (0, _acc, _vacc);
  }

  /**
    A machine's inbox word: `H(acc | vacc)`, of its queue's accumulator and its
    running verdict chain. While the chain is empty (the machine's queue has
    crossed no batch), the accumulator alone.

    @param _acc The accumulator.
    @param _vacc The verdict chain.

    @return _ The inbox word.
  */
  function inboxWord (
    bytes32 _acc,
    bytes32 _vacc
  ) public pure returns (bytes32) {
    return _vacc == 0 ? _acc : keccak256(abi.encodePacked(_acc, _vacc));
  }

  /**
    Settle the tree `shape` builds over `steps` and `facts`: keep the facts,
    then move each machine by each step that applies (`hindrance`) and skip the rest. `claim`
    is the claim the root defers to the program opening, and `link` the chunks
    its verification was sent in (`Verifier.openCommitted`). The public input is
    built here, from the steps, the facts and this contract's own values, so a
    verification of anything else is not found. Each step was proven from its
    own configuration over its own run, so one that applies is sound whatever
    became of the others; a fact holds whatever became of any step. A tree too
    wide for one transaction lands (`land`) and applies in parts (`applyPart`).

    @param _steps The steps, as `publicInputTree` takes them.
    @param _facts The facts.
    @param _shape The tree's shape.
    @param _claim The claim the root defers to the program opening.
    @param _link The chunks the verification was sent in; reverts with
      `NotVerified` unless a verification of this tree under them has
      finished, and with `NothingSettled` if no step applies and there is no
      fact.
    @param _openings One for each step, in order: what a step that applies
      publishes (`Opening`); reverts with `BadOpening` otherwise.
  */
  function settleTree (
    Step[] calldata _steps,
    Fact[] calldata _facts,
    bytes calldata _shape,
    uint256[] calldata _claim,
    bytes32 _link,
    Opening[] calldata _openings
  ) external {
    _verified(_tree(_steps, _facts, _shape), _claim, _link);
    _apply(_steps, _facts, _openings);
  }

  /**
    Revert with `NotVerified` unless a verification of the root over the tree
    of top word `top` has finished under `link`.

    @param _top The tree's top word.
    @param _claim The claim the root defers to the program opening.
    @param _link The chunks the verification was sent in.
  */
  function _verified (
    bytes32 _top,
    uint256[] memory _claim,
    bytes32 _link
  ) private view {
    if (
      !verifier.verifiedCommitted(
        programId, _publicInputOf(_top, _claim), keccak256(abi.encode(_claim)),
        _link
      )
    ) {
      revert NotVerified();
    }
  }

  /**
    Land the root over the tree of top word `top`: check its verification and
    keep the word, so that the tree's parts apply (`applyPart`). Nothing moves. A
    tree landed twice is landed.

    @param _top The tree's top word (`tree`).
    @param _claim The claim the root defers to the program opening.
    @param _link The chunks the verification was sent in; reverts with
      `NotVerified` unless a verification of the root under them has finished.
  */
  function land (
    bytes32 _top,
    uint256[] calldata _claim,
    bytes32 _link
  ) external {
    _verified(_top, _claim, _link);
    landed[_top] = true;
    emit Landed(_top);
  }

  /**
    Apply a part of the landed tree of top word `top`: the words `shape` leaves
    over `steps` and `facts`, side by side, stand at `levels[0].place` onward in
    the lowest list of `levels`, whose word stands at the next level's place,
    and so on up to `top`. With no level, the part is the whole tree. The part's
    facts are kept as one set (`factSets`), and then each step applies or is
    skipped as `settleTree` does it.

    @param _top The tree's top word; reverts with `NotLanded` unless it landed
      and the levels lead to it.
    @param _steps The part's steps, in the tree's order.
    @param _facts The part's facts, in the tree's order.
    @param _shape The part's shape (`tree`), which may leave several words.
    @param _levels The lists from the part up to the top, the lowest first;
      reverts with `BadShape` on a list of more than `FANOUT` words or a place
      the part's words do not fit at. Reverts with `NothingSettled` if no step
      applies and there is no fact.
    @param _openings One for each of the part's steps, as `settleTree` takes
      them.
  */
  function applyPart (
    bytes32 _top,
    Step[] calldata _steps,
    Fact[] calldata _facts,
    bytes calldata _shape,
    Level[] calldata _levels,
    Opening[] calldata _openings
  ) external {
    bytes32[] memory _words = _forest(_steps, _facts, _shape);
    bytes32 _at;
    if (_levels.length == 0) {
      if (_words.length != 1) {
        revert BadShape();
      }
      _at = _words[0];
    }
    for (uint256 l = 0; l < _levels.length; ++l) {
      bytes32[] memory _list = _levels[l].words;
      uint256 _place = _levels[l].place;
      uint256 _own = l == 0 ? _words.length : 1;
      if (_list.length > FANOUT || _place + _own > _list.length) {
        revert BadShape();
      }
      if (l == 0) {
        for (uint256 k = 0; k < _own; ++k) {
          _list[_place + k] = _words[k];
        }
      } else {
        _list[_place] = _at;
      }
      _at = list(_list);
    }
    if (_at != _top || !landed[_top]) {
      revert NotLanded();
    }
    _apply(_steps, _facts, _openings);
  }

  /**
    Post a batch of messages (`docs/posted-standard.md`, "Batch"): the caller's
    upload of nonce `nonce`, the aggregate proof's bytes and the entries
    appended beside them (`Uploads.appendEntry`), closed now. The caller
    resupplies the message words, which must chain to the upload's; the hub
    computes the aggregate word from them itself, the canonical tree
    (`batchWord`), and the batch id over the upload, its fingerprint, the
    header, the word and the entries hash. Each machine the batch names gets
    one marker in its queue, `H(batchId | e | "hub/bat")`. What
    the aggregate proves is judged later, by a landing or on L1; the batch's
    record keeps the batch fact a judge must state.

    @param _nonce The upload's nonce; reverts with `UnknownUpload` if a batch
      was posted over it, and as `Uploads.closeBatch` says.
    @param _header The aggregate's deferred claim, its cells as the standard
      writes them (`docs/posted-standard.md`, "Header"); the hub hashes it.
      It is logged, so that anyone may land the batch from the chain alone.
      Reverts with `BadShape` unless it is one 24-byte word for each of the
      program stack's coordinates and one for the value, then zeros to a whole
      16-byte cell, so every batch can be judged (`Judge`).
    @param _words The message words, in posted order; reverts with `BadShape`
      unless they are the upload's.

    @return _batch The batch's id.
  */
  function postMessages (
    uint256 _nonce,
    bytes calldata _header,
    bytes32[] calldata _words
  ) external returns (bytes32 _batch) {
    if (_header.length != (24 * (logBytecode + 5) + 15) / 16 * 16) {
      revert BadShape();
    }
    bytes32 _headerHash = keccak256(_header);
    bytes32 _upload = uploads.id(msg.sender, _nonce);
    if (batchOf[_upload] != 0) {
      revert UnknownUpload();
    }
    (
      bytes32 _fingerprint,
      uint256 _length,
      bytes32 _chain,
      uint256 _count,
      bytes32 _entries,
      uint256[] memory _machines,
      bytes32[] memory _es
    ) = uploads.closeBatch(msg.sender, _nonce);
    if (_words.length != _count) {
      revert BadShape();
    }
    bytes32 _at = 0;
    for (uint256 i = 0; i < _words.length; ++i) {
      _at = keccak256(abi.encodePacked(_at, _words[i]));
    }
    if (_at != _chain) {
      revert BadShape();
    }
    bytes32 _word = batchWord(_words);
    _batch = keccak256(
      abi.encodePacked(_upload, _fingerprint, _headerHash, _word, _entries)
    );
    batchOf[_upload] = _batch;
    batchFacts[_batch] = keccak256(
      abi.encodePacked(
        _batch, _fingerprint, _headerHash, _word, bytes16("hub/bfct"), bytes16(0)
      )
    );
    for (uint256 k = 0; k < _machines.length; ++k) {
      uint256 _machine = _machines[k];
      bytes32 _marker = keccak256(
        abi.encodePacked(_batch, _es[k], bytes16("hub/bat"))
      );
      uint256 _index = machines[_machine].messages++;
      queue[_machine][_index] = Queued({ commitment: _marker, time: 0 });
      batchAt[_machine][_index] = _batch;
      emit Marker(_machine, _index, _marker, _batch, _es[k]);
    }
    emit Messages(
      _batch, msg.sender, _upload, _fingerprint, _length, _headerHash, _word,
      _entries, _count, _header
    );
  }

  /**
    The word a batch's aggregate claims over `words`, in order: the canonical
    left-packed list tree, `list(words)` for at most `FANOUT`, and otherwise the
    list of the lists of each `FANOUT` in turn. The top is always a list.

    @param _words The words, 1 to `FANOUT * FANOUT` of them (`Uploads.MAX_ENTRIES`).

    @return _ The tree's word.
  */
  function batchWord (
    bytes32[] memory _words
  ) public pure returns (bytes32) {
    uint256 n = _words.length;
    if (n <= FANOUT) {
      return list(_words);
    }
    bytes32[] memory _lists = new bytes32[]((n + FANOUT - 1) / FANOUT);
    for (uint256 c = 0; c < _lists.length; ++c) {
      uint256 _from = c * FANOUT;
      uint256 _to = _from + FANOUT < n ? _from + FANOUT : n;
      bytes32[] memory _chunk = new bytes32[](_to - _from);
      for (uint256 k = _from; k < _to; ++k) {
        _chunk[k - _from] = _words[k];
      }
      _lists[c] = list(_chunk);
    }
    return list(_lists);
  }

  /**
    Keep `facts` as one set, accepting each batch a batch fact names, then
    move each machine by each of `steps` that applies (`hindrance`) and skip
    the rest. Their verification was checked.

    @param _steps The steps.
    @param _facts The facts; reverts with `NothingSettled` if no step applies
      and there is none.
  */
  function _apply (
    Step[] memory _steps,
    Fact[] memory _facts,
    Opening[] calldata _openings
  ) private {
    if (_openings.length != _steps.length) {
      revert BadOpening();
    }
    if (_facts.length > 0) {
      bytes32[] memory _words = new bytes32[](_facts.length);
      for (uint256 i = 0; i < _facts.length; ++i) {
        bytes32 _word = _leafWord(_facts[i]);
        if (_facts[i].program == BATCH_FACT) {
          _judge(_facts[i].fact, ACCEPTED);
        }
        _words[i] = _word;
      }
      bytes32 _root = factRoot(_words);
      factSets[_root] = _facts.length;
      for (uint256 i = 0; i < _facts.length; ++i) {
        emit Stated(_facts[i].program, _facts[i].fact, _root, i);
      }
    }
    bool _any = _facts.length > 0;
    for (uint256 i = 0; i < _steps.length; ++i) {
      Step memory _step = _steps[i];
      (uint256 _reason, bytes32 _inbox, bytes32 _vacc) = _hindrance(_step);
      if (_reason != 0) {
        emit Skipped(_step.machine, _step.before, _reason);
        continue;
      }
      Machine storage m = machines[_step.machine];
      m.configuration = _step.afterwards;
      m.inbox = _inbox;
      vaccs[_step.machine] = _vacc;
      m.taken = _step.queue;
      _any = true;
      emit Settled(
        _step.machine, _step.before, _step.afterwards, _step.consumed,
        _step.queue
      );
      _open(_step, _openings[i]);
    }
    if (!_any) {
      revert NothingSettled();
    }
  }

  /**
    Publish what a step that applied moved its machine to: its configuration,
    opened, and every exit its outbox gained, each logged (`Opened`, `Owed`).
    The opening must hash to the configuration the step reaches, and the exits
    must be exactly those from the count the hub holds for the machine to the
    count the opening states, the outbox's root over them its root: so no exit
    a settlement takes in goes unpublished. The step is proven; the opening
    only shows what it proved, and is checked against it, never trusted.

    @param _step The step, which applied.
    @param _o Its opening; reverts with `BadOpening` unless it is the step's.
  */
  function _open (
    Step memory _step,
    Opening calldata _o
  ) private {
    if (Outbox.configuration(_o.envelope) != _step.afterwards) {
      revert BadOpening();
    }
    uint256 _from = exitCount[_step.machine];
    if (_o.envelope.exits != _from + _o.exits.length) {
      revert BadOpening();
    }
    (bool _ok, bytes32 _root) = Outbox.root(_o.edge, _from, _o.exits);
    if (!_ok || _root != _o.envelope.outbox) {
      revert BadOpening();
    }
    exitCount[_step.machine] = _o.envelope.exits;
    emit Opened(
      _step.machine, _step.afterwards, _o.envelope.app, _o.envelope.inbox,
      _o.envelope.held, _o.envelope.outbox, _o.envelope.exits,
      _o.envelope.escrow, _o.envelope.posted
    );
    for (uint256 j = 0; j < _o.exits.length; ++j) {
      Exit calldata _x = _o.exits[j];
      emit Owed(
        _step.machine, _from + j, _x.to, _x.value, _x.origin, _x.owner, _x.data
      );
    }
  }

  /**
    The Merkle root of `words`: the words, zeros up to the next power of two,
    each pair hashed together a level at a time. One word is its own root.

    @param _words The words, at least one.

    @return _ The root.
  */
  function factRoot (
    bytes32[] memory _words
  ) public pure returns (bytes32) {
    uint256 _size = 1;
    while (_size < _words.length) {
      _size <<= 1;
    }
    bytes32[] memory _layer = new bytes32[](_size);
    for (uint256 k = 0; k < _words.length; ++k) {
      _layer[k] = _words[k];
    }
    while (_size > 1) {
      _size >>= 1;
      for (uint256 k = 0; k < _size; ++k) {
        _layer[k] = keccak256(abi.encodePacked(_layer[2 * k], _layer[2 * k + 1]));
      }
    }
    return _layer[0];
  }

  /**
    Whether a settlement stated that program `program` made `fact`, as entry
    `index` of the set of facts of root `root`, by the Merkle path `path` (the
    siblings from the leaf up). For any contract: it reads no machine.

    @param _program The fact program's id.
    @param _fact The fact.
    @param _root The set's root, as `Stated` logged it.
    @param _index The fact's place in the set.
    @param _path The siblings, as many as the set's tree is deep.

    @return _ Whether the fact was stated there.
  */
  function isFact (
    bytes32 _program,
    bytes32 _fact,
    bytes32 _root,
    uint256 _index,
    bytes32[] calldata _path
  ) public view returns (bool) {
    uint256 n = factSets[_root];
    if (n == 0 || _index >= n) {
      return false;
    }
    uint256 _depth = 0;
    while ((uint256(1) << _depth) < n) {
      ++_depth;
    }
    if (_path.length != _depth) {
      return false;
    }
    bytes32 _at = factWord(_program, _fact);
    for (uint256 k = 0; k < _depth; ++k) {
      _at = (_index >> k) & 1 == 0
        ? keccak256(abi.encodePacked(_at, _path[k]))
        : keccak256(abi.encodePacked(_path[k], _at));
    }
    return _at == _root;
  }

  /**
    Record for good that program `program` made `fact`, as `isFact` finds it, so
    that `holds` answers without a path from then on. Anyone records.

    @param _program The fact program's id.
    @param _fact The fact.
    @param _root The set's root.
    @param _index The fact's place in the set.
    @param _path The siblings; reverts with `UnknownFacts` unless `isFact`.
  */
  function record (
    bytes32 _program,
    bytes32 _fact,
    bytes32 _root,
    uint256 _index,
    bytes32[] calldata _path
  ) external {
    if (!isFact(_program, _fact, _root, _index, _path)) {
      revert UnknownFacts();
    }
    recorded[factWord(_program, _fact)] = true;
    emit Recorded(_program, _fact);
  }

  /**
    Whether that program `program` made `fact` was recorded (`record`).

    @param _program The fact program's id.
    @param _fact The fact.

    @return _ Whether it was.
  */
  function holds (
    bytes32 _program,
    bytes32 _fact
  ) external view returns (bool) {
    return recorded[factWord(_program, _fact)];
  }
}

// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Planner } from "../script/Planner.sol";
import {
  Fact, Hub, Step as Move, UnknownMachine, NothingSettled, NotVerified, StepCount
} from "../src/hub/Hub.sol";
import {
  MachineVault, Envelope, Paid
} from "../src/hub/MachineVault.sol";
import { MachineFact } from "../src/hub/MachineFact.sol";
import { Codec, TooLong } from "../src/machine/Codec.sol";
import { Shapes } from "./Shapes.sol";
import { Opening } from "../src/hub/Outbox.sol";
import { Openings } from "../script/Openings.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The hub with five machines of three kinds (two run Brainfuck, two hold coins,
  one holds shielded coins), each created by its vault: messages posted through
  the vaults, interleaved, some with ether; the reference machines' runs proven
  as roots of the hub's proof tree (`cargo run --release -p hubsettle`), a root
  over two machines, one over all five and one over a single machine, each
  walking its machines' queues. The shielded machine passes the junk posted to
  it and makes Carol's note from her deposit. Each root is verified through the
  coordinator in transactions under the gas cap, and its machines settled by
  one call (`settleTree`, in the canonical tree). Then the ether comes out:
  each configuration pinned, and every exit paid by its vault. Then what
  settles nothing: a root over a message nobody posted, a root made for another
  hub, steps in another order, a machine of another kind; and steps whose
  machines moved first, skipped while the rest apply.

  @custom:date December 11th, 2026.
*/
contract HubTest is
  Test,
  Planner {

  /**
    A root as its prover hands it over.

    @param proof The proof's bytes.
    @param steps The machines' steps the root proves, in order.
    @param publicInput The root's public input.
    @param claim The claim the root defers on the program's stacked bytecode:
      its point, then its value.
  */
  struct Root {
    bytes proof;
    Move[] steps;
    bytes32 publicInput;
    uint256[] claim;
  }

  /// The `land.json` of the root that lists a step reaching a configuration, by `H(machine, afterwards)`, and the
  /// step's place in it, plus one: where its opening is read (`opened`).
  mapping (bytes32 => string) private lands;
  mapping (bytes32 => uint256) private places;

  /// Where `cargo run --release -p hubsettle` writes the roots and the session.
  string constant DIR = "../artifacts/hub/";

  /// The most gas a transaction's units may use.
  uint256 constant BUDGET = 12_000_000;

  /**
    The text of `session.json`: what was posted, and what each settlement must
    leave on chain.
  */
  string session;

  /// The hub under test.
  Hub hub;

  /// Each machine's vault, which created it and alone posts to it.
  MachineVault[] vaults;

  /**
    The program every root is of: the hub guest's commitment, from `first.json`.
  */
  Program program;

  /// A test sends its transactions as itself: nothing to do before each.
  function beforeTransaction () internal override { }

  /**
    Reads the session, deploys the verifier and its stages, puts the hub at the
    chain and address the roots were made for, and creates the five machines.
  */
  function setUp () public {
    session = vm.readFile(string.concat(DIR, "session.json"));
    string memory _first = vm.readFile(string.concat(DIR, "first.json"));
    program = Program({
      iv: vm.parseJsonBytes32(_first, ".iv"),
      logBytecode: vm.parseJsonUint(_first, ".log_bytecode"),
      root: vm.parseJsonBytes32(_first, ".root"),
      logInvRate: vm.parseJsonUint(_first, ".program_log_inv_rate")
    });
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );

    // The roots were made for one chain and one address: the hub is put there.
    vm.chainId(vm.parseJsonUint(session, ".chain_id"));
    address _where = address(bytes20(vm.parseJsonBytes(session, ".contract")));
    deployCodeTo("Hub.sol:Hub", abi.encode(verifier, program), _where);
    hub = Hub(_where);

    /*
      Five machines of three kinds, each created by its vault from the kind's
      word. Two of a kind start from the one genesis: what tells them apart is
      where they settle.
    */
    bytes32[] memory _domains = vm.parseJsonBytes32Array(session, ".domains");
    bytes32[] memory _kinds = vm.parseJsonBytes32Array(session, ".apps");
    bytes32[] memory _geneses = vm.parseJsonBytes32Array(session, ".geneses");
    bytes32[] memory _words = vm.parseJsonBytes32Array(session, ".app_words");
    for (uint256 k = 0; k < _domains.length; ++k) {
      MachineVault _vault = new MachineVault(hub, _kinds[k], _words[k], "machine", new bytes32[](0));
      vaults.push(_vault);
      assertEq(_vault.machine(), k);
      assertEq(hub.creators(k), address(_vault));
      assertEq(_vault.genesis(_words[k]), _geneses[k]);
      assertEq(hub.domain(k), _domains[k]);
    }
    assertEq(hub.count(), 5);
    assertEq(_kinds[0], _kinds[2]);
    assertEq(_kinds[1], _kinds[3]);
    assertTrue(_kinds[0] != _kinds[1]);
    assertTrue(_kinds[4] != _kinds[0] && _kinds[4] != _kinds[1]);
  }

  /**
    Reads the root `_name`: its proof from `<_name>.proof`, its steps, public
    input and claim from `<_name>.land.json`; checks that `<_name>.json` names
    the hub's program and the same public input.

    @param _name The root's name.

    @return _ The root.
  */
  function root (
    string memory _name
  ) private returns (Root memory) {
    Root memory _rOutput;
    string memory _json = vm.readFile(string.concat(DIR, _name, ".json"));
    string memory _land = vm.readFile(string.concat(DIR, _name, ".land.json"));
    _rOutput.proof = vm.readFileBinary(string.concat(DIR, _name, ".proof"));
    uint256[] memory _machines = vm.parseJsonUintArray(_land, ".machines");
    bytes32[] memory _before = vm.parseJsonBytes32Array(_land, ".before");
    bytes32[] memory _afterwards = vm.parseJsonBytes32Array(_land, ".after");
    bytes32[] memory _inbox = vm.parseJsonBytes32Array(_land, ".inbox");
    uint256[] memory _queue = vm.parseJsonUintArray(_land, ".queue");
    _rOutput.steps = new Move[](_machines.length);
    for (uint256 k = 0; k < _machines.length; ++k) {
      _rOutput.steps[k] = Move({
        machine: _machines[k],
        before: _before[k],
        afterwards: _afterwards[k],
        consumed: _inbox[k],
        queue: _queue[k]
      });
      bytes32 _key = keccak256(abi.encode(_machines[k], _afterwards[k]));
      lands[_key] = _land;
      places[_key] = k + 1;
    }
    _rOutput.publicInput = vm.parseJsonBytes32(_land, ".public_input");
    _rOutput.claim = vm.parseJsonUintArray(_land, ".claim");

    /*
      Every root is of the one program, whatever kinds of machine are beneath
      it.
    */
    assertEq(vm.parseJsonBytes32(_json, ".iv"), program.iv);
    assertEq(vm.parseJsonBytes32(_json, ".root"), program.root);
    assertEq(vm.parseJsonBytes32(_json, ".public_input"), _rOutput.publicInput);
    return _rOutput;
  }

  /**
    Posts the session's messages through the machines' vaults, in order, each
    sent by the account and with the ether the session gave it, and checks each
    commitment against the reference.
  */
  function post () private {
    uint256[] memory _machines =
      vm.parseJsonUintArray(session, ".post_machine");
    bytes[] memory _messages = vm.parseJsonBytesArray(session, ".post_message");
    address[] memory _origins = vm.parseJsonAddressArray(session, ".post_origin");
    bytes32[] memory _values = vm.parseJsonBytes32Array(session, ".post_value");
    bytes32[] memory _commitments =
      vm.parseJsonBytes32Array(session, ".commitments");
    for (uint256 k = 0; k < _machines.length; ++k) {
      uint256 _value = uint256(_values[k]);
      hoax(_origins[k], _value);
      assertEq(
        vaults[_machines[k]].post{ value: _value }(_messages[k]),
        _commitments[k],
        "a message commits as the reference"
      );
    }
  }

  /**
    Verify a root through the coordinator: opened, then every transaction of its
    plan. Returns the link its session is known by.

    @param _r The root to verify.

    @return _ The link its session is known by: the first chunk's.
  */
  function verify (
    Root memory _r
  ) private returns (bytes32) {
    bytes memory _initial =
      verifier.initialStateCommitted(program, _r.publicInput, _r.claim);
    (Step[] memory _steps, uint256 _largest, uint256 _gasUsed) = this.plan(
      _r.proof, "", _initial, BUDGET
    );
    bytes32[] memory _link = this.links(_r.proof, _steps);
    bytes32 _id =
      verifier.openCommitted(program, _r.publicInput, _r.claim, _link[0]);
    (uint256 _widest, uint256 _total) = this.send(
      _r.proof, _id, _initial, _steps, _link
    );
    console.log(
      "  %d transactions, %d gas of units, largest unit %d", _steps.length,
      _gasUsed, _largest
    );
    console.log(
      "  calldata: largest transaction %d bytes, %d in all", _widest, _total
    );
    assertTrue(
      verifier.verifiedCommitted(
        verifier.programId(program), _r.publicInput, verifier.claimId(_r.claim),
        _link[0]
      )
    );
    return _link[0];
  }

  /**
    Verify and settle the root `_name`.

    @param _name The root's name.

    @return _ The root.
  */
  function land (
    string memory _name
  ) private returns (Root memory) {
    Root memory _r = root(_name);
    console.log(_name);
    bytes32 _link = verify(_r);
    settle(_r.steps, _r.claim, _link);
    return _r;
  }

  /**
    The hash of a machine's settled configuration.

    @param _machine The machine's index.

    @return _ The configuration's hash.
  */
  function configuration (
    uint256 _machine
  ) private view returns (bytes32) {
    bytes32 _valueOutput;
    (, _valueOutput, , , ) = hub.machines(_machine);
    return _valueOutput;
  }

  /**
    Settle `_steps` by `settleTree`, in the canonical tree the roots were
    proven in, with no fact.

    @param _steps The steps.
    @param _claim The claim the root defers.
    @param _link The link of the verification to settle by.
  */
  function settle (
    Move[] memory _steps,
    uint256[] memory _claim,
    bytes32 _link
  ) private {
    hub.settleTree(
      _steps, new Fact[](0), Shapes.canonical(_steps.length), _claim, _link,
      opened(_steps)
    );
  }

  /**
    What a settlement publishes of each of `_steps`: the opening the root that
    lists the step gives it, or none for a step no root read lists, which must
    not apply.

    @param _steps The steps.

    @return _openings One for each step.
  */
  function opened (
    Move[] memory _steps
  ) private view returns (Opening[] memory _openings) {
    _openings = new Opening[](_steps.length);
    for (uint256 k = 0; k < _steps.length; ++k) {
      bytes32 _key = keccak256(abi.encode(_steps[k].machine, _steps[k].afterwards));
      if (places[_key] != 0) {
        _openings[k] = Openings.one(
          lands[_key], string.concat(".openings[", vm.toString(places[_key] - 1), "]")
        );
      }
    }
  }

  /**
    The public input of a root over `_steps` in the canonical tree, with no
    fact.

    @param _steps The steps.
    @param _claim The claim the root defers.

    @return _ The public input.
  */
  function publicInput (
    Move[] memory _steps,
    uint256[] memory _claim
  ) private view returns (bytes32) {
    return hub.publicInputTree(
      _steps, new Fact[](0), Shapes.canonical(_steps.length), _claim
    );
  }

  /**
    Settling `_steps` reverts with `_why`, and no machine's configuration moves.

    @param _steps The steps to settle.
    @param _claim The claim the root defers.
    @param _link The link of the verification to settle by.
    @param _why The selector of the error the hub must revert with.
  */
  function refused (
    Move[] memory _steps,
    uint256[] memory _claim,
    bytes32 _link,
    bytes4 _why
  ) private {
    bytes32[5] memory _before = [
      configuration(0), configuration(1), configuration(2), configuration(3),
      configuration(4)
    ];
    vm.expectRevert(_why);
    settle(_steps, _claim, _link);
    for (uint256 k = 0; k < 5; ++k) {
      assertEq(configuration(k), _before[k]);
    }
  }

  /**
    Thirteen messages, five machines of three kinds, three settlements that walk
    the queues, each one root and one call: the first over a Brainfuck machine
    and a coins machine, the second over all five, the third over one.
  */
  function test_machines_of_three_kinds_settle_under_one_root () public {
    post();
    Root memory _first = root("first");
    Root memory _second = root("second");
    Root memory _third = root("third");
    assertEq(_first.steps.length, 2);
    assertEq(_second.steps.length, 5);
    assertEq(_third.steps.length, 1);

    /*
      The contract states what the prover proved: its public input for these
      steps is the root's.
    */
    assertEq(publicInput(_first.steps, _first.claim), _first.publicInput);

    // Verified, and until then nothing settles.
    refused(
      _first.steps, _first.claim, bytes32(uint256(1)), NotVerified.selector
    );
    console.log("first: two machines");
    bytes32 _link = verify(_first);

    /*
      The steps in another order are another root's, and so is one step of the
      two.
    */
    Move[] memory _swapped = new Move[](2);
    (_swapped[0], _swapped[1]) = (_first.steps[1], _first.steps[0]);
    refused(_swapped, _first.claim, _link, NotVerified.selector);
    Move[] memory _half = new Move[](1);
    _half[0] = _first.steps[0];
    refused(_half, _first.claim, _link, NotVerified.selector);

    /*
      Verified: each step's run is the queue's own, which the hub walks itself,
      so both steps apply.
    */
    uint256 _gas = gasleft();
    settle(_first.steps, _first.claim, _link);
    console.log("  settle: %d gas of execution", _gas - gasleft());
    assertEq(configuration(0), _first.steps[0].afterwards);
    assertEq(configuration(1), _first.steps[1].afterwards);

    // The same root does not settle twice: its machines stand elsewhere.
    refused(_first.steps, _first.claim, _link, NothingSettled.selector);
    assertEq(
      publicInput(_second.steps, _second.claim), _second.publicInput
    );
    land("second");
    land("third");
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    bytes32[] memory _inboxes = vm.parseJsonBytes32Array(session, ".inboxes");
    uint256[] memory _queues = vm.parseJsonUintArray(session, ".queues");
    uint256[5] memory _posted = [uint256(2), 3, 3, 3, 2];
    for (uint256 k = 0; k < 5; ++k) {
      (
        , bytes32 _settled, bytes32 _inbox, uint256 _messages, uint256 _taken
      ) = hub.machines(k);
      assertEq(
        _settled, _configurations[k],
        "a machine settled where the reference stands"
      );
      assertEq(_inbox, _inboxes[k]);
      assertEq(_taken, _queues[k]);
      assertEq(_messages, _posted[k]);
      assertEq(_taken, _posted[k], "every queued message consumed");
    }

    /*
      A step's end is what the contract walked, not a settler's word: another
      queue position names another run.
    */
    Move memory _lied = _third.steps[0];
    _lied.before = configuration(2);
    _lied.queue -= 1;
    assertEq(hub.hindrance(_lied), 2);
  }

  /**
    A root over five machines, two of which another root moved first: the steps
    that still apply settle, and the others are skipped.
  */
  function test_steps_that_still_apply_settle () public {
    post();
    Root memory _second = root("second");
    console.log("second");
    bytes32 _link = verify(_second);
    // Machines 0 and 1 stand at genesis, not where the first settlement leaves them: their steps are skipped.
    vm.expectEmit(true, false, false, true, address(hub));
    emit Hub.Skipped(1, _second.steps[1].before, 1);
    settle(_second.steps, _second.claim, _link);
    bytes32[] memory _geneses = vm.parseJsonBytes32Array(session, ".geneses");
    assertEq(configuration(0), _geneses[0]);
    assertEq(configuration(1), _geneses[1]);
    assertEq(configuration(3), _second.steps[0].afterwards);
    assertEq(configuration(2), _second.steps[2].afterwards);
    assertEq(configuration(4), _second.steps[4].afterwards);
    refused(_second.steps, _second.claim, _link, NothingSettled.selector);
  }

  /// Roots that prove and settle nothing as they are.
  function test_roots_the_hub_refuses () public {
    post();
    Root memory _first = root("first");

    /*
      Over a message nobody posted to machine 1: verified, it settles nothing,
      for the queue holds another.
    */
    Root memory _forged = root("forged");
    assertEq(_forged.steps[0].machine, 1);
    console.log("forged");
    bytes32 _link = verify(_forged);
    assertEq(hub.hindrance(_forged.steps[0]), 2);
    refused(_forged.steps, _forged.claim, _link, NothingSettled.selector);

    /*
      Made for another hub: it verifies as what it is, and this hub states
      another public input.
    */
    Root memory _elsewhere = root("otherhub");
    assertTrue(
      publicInput(_elsewhere.steps, _elsewhere.claim) !=
      _elsewhere.publicInput
    );
    console.log("otherhub");
    _link = verify(_elsewhere);
    refused(_elsewhere.steps, _elsewhere.claim, _link, NotVerified.selector);

    /*
      A machine of another kind (a coins machine, as it happens), from machine 0's
      genesis, sent machine 0's messages: machine 0's steps are not its own,
      under any name.
    */
    uint256 _other =
      hub.create(
        vm.parseJsonBytes32Array(session, ".apps")[1],
        vm.parseJsonBytes32Array(session, ".geneses")[0], "other"
      );
    uint256[] memory _machines =
      vm.parseJsonUintArray(session, ".post_machine");
    bytes[] memory _messages = vm.parseJsonBytesArray(session, ".post_message");
    address[] memory _origins = vm.parseJsonAddressArray(session, ".post_origin");
    bytes32[] memory _values = vm.parseJsonBytes32Array(session, ".post_value");
    for (uint256 k = 0; k < _machines.length; ++k) {
      if (_machines[k] == 0) {
        hub.post(
          _other, _origins[k], uint256(_values[k]), _messages[k]
        );
      }
    }
    console.log("first");
    _link = verify(_first);

    /*
      A copy: a struct in memory is a reference, and the root's own steps are
      settled below.
    */
    Move[] memory _renamed = new Move[](2);
    Move memory _zero = _first.steps[0];
    _renamed[0] = Move({
      machine: _other, before: _zero.before, afterwards: _zero.afterwards,
      consumed: _zero.consumed, queue: _zero.queue
    });
    _renamed[1] = _first.steps[1];
    refused(_renamed, _first.claim, _link, NotVerified.selector);

    /*
      Steps that name no machine, and none at all. Seventeen, one more than a
      bundle, are a tree like any other: no root of them was verified.
    */
    _renamed[0].machine = _other + 1;
    refused(_renamed, _first.claim, _link, UnknownMachine.selector);
    refused(new Move[](0), _first.claim, _link, StepCount.selector);
    Move[] memory _many = new Move[](17);
    for (uint256 k = 0; k < _many.length; ++k) {
      _many[k] = _first.steps[0];
    }
    refused(_many, _first.claim, _link, NotVerified.selector);

    // The root itself still settles.
    settle(_first.steps, _first.claim, _link);
    assertEq(configuration(0), _first.steps[0].afterwards);
  }

  /// What a post refuses.
  function test_posts () public {
    vm.expectRevert(UnknownMachine.selector);
    hub.post(5, address(0), 0, "");
    bytes memory _over = new bytes(32768);
    vm.expectRevert(TooLong.selector);
    vaults[0].post(_over);
    post();

    // The words of a list of one and of two differ by more than their count.
    bytes32[] memory _a = new bytes32[](1);
    bytes32[] memory _b = new bytes32[](2);
    _a[0] = bytes32(uint256(7));
    _b[0] = bytes32(uint256(7));
    assertTrue(hub.list(_a) != hub.list(_b));
  }

  /// The zero hashes of an outbox, `z_0` to `z_32`.
  function zeros () private pure returns (bytes32[33] memory _z) {
    for (uint256 k = 0; k < 32; ++k) {
      _z[k + 1] = Codec.hash(_z[k], _z[k]);
    }
  }

  /**
    The root of an outbox holding `_leaves` from index 0, and the path of leaf
    `_at`, built here apart from the prover's tree.
  */
  function outbox (
    bytes32[] memory _leaves,
    uint256 _at
  ) private pure returns (bytes32 _root, bytes32[32] memory _path) {
    bytes32[33] memory _z = zeros();
    bytes32[] memory _level = _leaves;
    for (uint256 k = 0; k < 32; ++k) {
      _path[k] = (_at ^ 1) < _level.length ? _level[_at ^ 1] : _z[k];
      bytes32[] memory _up = new bytes32[]((_level.length + 1) / 2);
      for (uint256 i = 0; i < _up.length; ++i) {
        bytes32 _right = 2 * i + 1 < _level.length ? _level[2 * i + 1] : _z[k];
        _up[i] = Codec.hash(_level[2 * i], _right);
      }
      _level = _up;
      _at >>= 1;
    }
    _root = _level.length == 0 ? _z[32] : _level[0];
  }

  /// Machine `_k` as the session's last settlement leaves it, opened.
  function opened (uint256 _k) private view returns (Envelope memory) {
    return Envelope({
      app: vm.parseJsonBytes32Array(session, ".final_apps")[_k],
      inbox: vm.parseJsonBytes32Array(session, ".final_inboxes")[_k],
      held: uint256(vm.parseJsonBytes32Array(session, ".final_held")[_k]),
      outbox: vm.parseJsonBytes32Array(session, ".final_outboxes")[_k],
      exits: vm.parseJsonUintArray(session, ".final_exits")[_k],
      escrow: vm.parseJsonBytes32Array(session, ".final_escrows")[_k],
      posted: vm.parseJsonBytes32Array(session, ".final_posted")[_k]
    });
  }

  /**
    Value in and out, end to end: ether posted through the vaults, the runs
    settled under proven roots, each machine's configuration pinned, and every
    exit paid out of its vault by a path built here. Brainfuck pays back the
    ether sent with its message; each vault then holds exactly what its
    machine says it holds.
  */
  function test_exits_are_paid_from_settled_roots () public {
    post();
    land("first");
    land("second");
    land("third");
    bytes32[] memory _finals =
      vm.parseJsonBytes32Array(session, ".final_configurations");
    uint256[] memory _machines = vm.parseJsonUintArray(session, ".exit_machine");
    bytes32[] memory _tos = vm.parseJsonBytes32Array(session, ".exit_to");
    bytes32[] memory _values = vm.parseJsonBytes32Array(session, ".exit_value");
    for (uint256 k = 0; k < 5; ++k) {
      Envelope memory _e = opened(k);
      assertEq(configuration(k), _finals[k], "settled where the session ends");
      assertEq(vaults[k].configuration(_e), _finals[k], "the envelope opens it");
      assertEq(hub.pin(k), _finals[k]);

      // The machine's exits, in order: the outbox built here is the guest's.
      bytes32[] memory _leaves = new bytes32[](_e.exits);
      uint256 _n;
      for (uint256 i = 0; i < _machines.length; ++i) {
        if (_machines[i] == k) {
          _leaves[_n++] = vaults[k].exit(
            _tos[i], uint256(_values[i]), keccak256(new bytes(32)), 0, _tos[i]
          );
        }
      }
      assertEq(_n, _e.exits, "every exit the machine owes is listed");
      (bytes32 _root, ) = outbox(_leaves, 0);
      assertEq(_root, _e.outbox);

      _n = 0;
      for (uint256 i = 0; i < _machines.length; ++i) {
        if (_machines[i] != k) {
          continue;
        }
        (, bytes32[32] memory _path) = outbox(_leaves, _n);
        address _to = address(uint160(uint256(_tos[i])));
        uint256 _before = _to.balance;
        vaults[k].execute(_e, _n, _tos[i], uint256(_values[i]), "", 0, _tos[i], _path);
        assertEq(_to.balance, _before + uint256(_values[i]), "the exit is paid");
        vm.expectRevert(Paid.selector);
        vaults[k].execute(_e, _n, _tos[i], uint256(_values[i]), "", 0, _tos[i], _path);
        ++_n;
      }
      // Every message posted was consumed: what the vault holds is the purse.
      assertEq(address(vaults[k]).balance, _e.held, "the vault holds the purse");
    }
  }

  /**
    A fact about a machine, read on L1. The session proved, in zero knowledge,
    that machine 1 as the second root leaves it holds Alice's change of 70, and
    stated it in a root of its own (`holding`). Once the configuration is pinned
    the fact held there, for good; it holds of the machine's current
    configuration only until the machine moves on. Of a machine of
    another kind, or one never pinned there, it says nothing; of a machine of
    the right kind made from a forged genesis it reads as true, which is why a
    reader names the machine it trusts.
  */
  function test_a_fact_about_a_machine () public {
    post();
    land("first");
    land("second");
    bytes32 _configuration =
      vm.parseJsonBytes32(session, ".holding_configuration");
    bytes32 _statement = vm.parseJsonBytes32(session, ".holding_statement");
    bytes32 _program = vm.parseJsonBytes32(session, ".holding_program");
    assertEq(configuration(1), _configuration, "machine 1 stands where it was read");
    assertEq(
      MachineFact.fact(_configuration, _statement),
      vm.parseJsonBytes32(session, ".holding_fact")
    );
    (bytes32 _coins, , , , ) = hub.machines(1);

    // The root states the fact alone, and the hub keeps it as a set of one.
    Root memory _r = root("holding");
    string memory _land = vm.readFile(string.concat(DIR, "holding.land.json"));
    bytes32[] memory _programs =
      vm.parseJsonBytes32Array(_land, ".fact_programs");
    bytes32[] memory _facts = vm.parseJsonBytes32Array(_land, ".facts");
    assertEq(_facts.length, 1);
    assertEq(_programs[0], _program);
    Fact[] memory _stated = new Fact[](1);
    _stated[0] = Fact({ program: _programs[0], fact: _facts[0] });
    bytes32 _link = verify(_r);
    hub.settleTree(
      _r.steps, _stated, vm.parseJsonBytes(_land, ".shape"), _r.claim, _link,
      opened(_r.steps)
    );
    bytes32[] memory _words = new bytes32[](1);
    _words[0] = hub.factWord(_program, _facts[0]);
    bytes32 _set = hub.factRoot(_words);
    bytes32[] memory _path = new bytes32[](0);

    // Until it is pinned, the configuration is the machine's only now.
    assertFalse(MachineFact.heldAt(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
    assertTrue(MachineFact.holdsNow(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
    hub.pin(1);
    assertTrue(MachineFact.heldAt(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
    // Another statement, another kind, another machine of the kind: nothing.
    assertFalse(MachineFact.heldAt(
      hub, 1, _coins, _program, _configuration, bytes32(uint256(1)), _set, 0,
      _path
    ));
    (bytes32 _brainfuck, , , , ) = hub.machines(0);
    assertFalse(MachineFact.heldAt(
      hub, 1, _brainfuck, _program, _configuration, _statement, _set, 0, _path
    ));
    assertFalse(MachineFact.heldAt(
      hub, 3, _coins, _program, _configuration, _statement, _set, 0, _path
    ));

    // The third moves machine 2 alone: machine 1 stands where it was read, and the fact still holds now.
    land("third");
    assertTrue(MachineFact.holdsNow(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));

    // A coins machine whose creator wrote the coin into its genesis: the fact
    // reads true of it. Only the reader's own choice of machine refuses it.
    uint256 _forged = hub.create(_coins, _configuration, "forged");
    hub.pin(_forged);
    assertTrue(MachineFact.heldAt(
      hub, _forged, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
  }
}

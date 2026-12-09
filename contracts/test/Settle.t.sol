// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Codec, TooLong } from "../src/machine/Codec.sol";
import { Machine, UnknownInbox, NotVerified } from "../src/machine/Machine.sol";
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
  @title Streams
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The codec's calldata routines, reachable from a test.

  @custom:date December 9th, 2026.
*/
contract Streams {

  /**
    `Codec.flat` of a stream in calldata.

    @param _stream The stream's bytes.

    @return _ The stream's digest, as the inbox hashes it.
  */
  function flat (
    bytes calldata _stream
  ) external pure returns (bytes32) {
    return Codec.flat(_stream);
  }

  /**
    The same, with the memory it hashes in holding ones before: the padding must
    not be taken from it.

    @param _stream The stream's bytes.

    @return _ The stream's digest, as the inbox hashes it.
  */
  function flatDirty (
    bytes calldata _stream
  ) external pure returns (bytes32) {
    assembly ("memory-safe") {
      let _buf := mload(0x40)
      for {
        let k := 0
      } lt(k, add(calldatasize(), 0x400)) {
        k := add(k, 0x20)
      } {
        mstore(add(_buf, k), not(0))
      }
    }
    return Codec.flat(_stream);
  }

  /**
    `Codec.publicInput`, with the claim in calldata.

    @param _iv The program's Fiat-Shamir IV.
    @param _statement The node's statement.
    @param _claim The deferred claim on the program's bytecode: the point's
      field elements, then the value.

    @return _ The node's public input.
  */
  function publicInput (
    bytes32 _iv,
    bytes32 _statement,
    uint256[] calldata _claim
  ) external pure returns (bytes32) {
    return Codec.publicInput(_iv, _statement, _claim);
  }
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Metered
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A machine that says what a post spends: the gas between the first and the last
  statement of `post`, read in the frame that runs it, so that nothing a test
  holds in memory is counted.

  @custom:date December 9th, 2026.
*/
contract Metered is
  Machine {

  /**
    A `Machine` bound to `_verifier_` and `_program`.

    @param _verifier_ The verifier that settles steps.
    @param _program The program every settled proof must have run, by its
      commitment.
  */
  constructor (
    Verifier _verifier_,
    Program memory _program
  ) Machine(_verifier_, _program) { }

  /**
    Posts a message and returns the gas `post` spent, measured in this frame.

    @param _program The message's Brainfuck source.
    @param _input The input the program's `,` reads.

    @return _ The gas between the first and the last statement of `post`.
  */
  function metered (
    bytes calldata _program,
    bytes calldata _input
  ) external returns (uint256) {
    uint256 _used = gasleft();
    post(_program, _input);
    _used -= gasleft();
    return _used;
  }
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title SettleTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The inbox and the settlement against the reference machine's vectors (`cargo
  run --release -p machine`) and the proof tree's roots (`crates/tree`).

  @custom:date December 9th, 2026.
*/
contract SettleTest is
  Test {

  /**
    The reference machine's vectors, written by `cargo run --release -p
    machine`.
  */
  string constant VECTORS = "../artifacts/phase2/vectors.json";

  /// Where the proof tree's roots and their statements are written.
  string constant TREE_DIR = "../artifacts/tree/";

  /// The sessions the vectors hold.
  uint256 constant SESSIONS = 4;

  /// EIP-7825.
  uint256 constant TX_GAS_CAP = 16_777_216;

  /// The text of `VECTORS`.
  string json;

  /// The codec's calldata routines.
  Streams streams;

  /// The verifier, with its stages, that every machine here is bound to.
  Verifier verifier;

  /// Reads the vectors and deploys the stream routines and the verifier.
  function setUp () public {
    json = vm.readFile(VECTORS);
    streams = new Streams();
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );
  }

  /**
    A fresh machine of a placeholder program, for tests that need no proof.

    @return _ The machine.
  */
  function machine () private returns (Machine) {
    return new Machine(verifier, Program({
        iv: bytes32(uint256(1)),
        logBytecode: 18,
        root: bytes32(uint256(2)),
        logInvRate: 4
      })
    );
  }

  /**
    The JSON path of one message of one session.

    @param _session The session's index in the vectors.
    @param _m The message's index in the session.

    @return _ The path `.sessions[<_session>].messages[<_m>]`.
  */
  function message (
    uint256 _session,
    uint256 _m
  ) private pure returns (string memory) {
    return string.concat(
      ".sessions[", vm.toString(_session), "].messages[", vm.toString(_m), "]"
    );
  }

  /**
    `flat` of the reference, the slow way: the bytes, the padding and the
    length's word, concatenated.

    @param _stream The stream's bytes; its length fits in two bytes.

    @return _ The stream's digest.
  */
  function slow (
    bytes memory _stream
  ) private pure returns (bytes32) {
    uint256 _padded =
      ((_stream.length + Codec.CHUNK - 1) / Codec.CHUNK) * Codec.CHUNK;
    bytes memory _tail = new bytes(_padded - _stream.length + 32);
    _tail[_padded - _stream.length] = bytes1(uint8(_stream.length));
    _tail[_padded - _stream.length + 1] = bytes1(uint8(_stream.length >> 8));
    return keccak256(bytes.concat(_stream, _tail));
  }

  /**
    Every message of the vectors, the longest a stream may be among them: both
    digests as the reference hashes them.
  */
  function test_digests_match_the_reference () public view {
    uint256 _longest;
    for (uint256 _session = 0; _session < SESSIONS; ++_session) {
      uint256 _count =
        vm.parseJsonUint(
          json,
          string.concat(".sessions[", vm.toString(_session), "].message_count")
        );
      for (uint256 m = 0; m < _count; ++m) {
        bytes memory _program =
          vm.parseJsonBytes(
            json, string.concat(message(_session, m), ".program")
          );
        bytes memory _input =
          vm.parseJsonBytes(
            json, string.concat(message(_session, m), ".input")
          );
        if (_program.length > _longest) {
          _longest = _program.length;
        }
        assertEq(
          streams.flat(_program),
          vm.parseJsonBytes32(
            json, string.concat(message(_session, m), ".program_digest")
          )
        );
        assertEq(
          streams.flat(_input),
          vm.parseJsonBytes32(
            json, string.concat(message(_session, m), ".input_digest")
          )
        );
        assertEq(streams.flatDirty(_input), streams.flat(_input));
      }
    }
    assertEq(
      _longest, Codec.MAX_BYTES,
      "the vectors hold a stream of the greatest length"
    );
  }

  /**
    Lengths around every chunk's edge, zero bytes at a stream's end among them,
    in memory that held ones; and one byte too many, which nothing may post: no
    proof could take such a stream in.
  */
  function test_digests_at_the_edges () public {
    uint256[13] memory _lengths =
      [uint256(0), 1, 2, 255, 256, 271, 272, 273, 543, 544, 545, 32766, 32767];
    for (uint256 k = 0; k < _lengths.length; ++k) {
      bytes memory _stream = new bytes(_lengths[k]);
      for (uint256 j = 0; j + 2 < _stream.length; ++j) {
        _stream[j] = bytes1(uint8(uint256(keccak256(abi.encode(k, j)))));
      }
      assertEq(streams.flat(_stream), slow(_stream), "a stream");
      assertEq(
        streams.flatDirty(_stream), slow(_stream),
        "a stream, in memory that held ones"
      );
    }

    // A zero byte more is another stream.
    assertTrue(streams.flat(new bytes(271)) != streams.flat(new bytes(272)));
    assertTrue(streams.flat(new bytes(272)) != streams.flat(new bytes(273)));
    assertTrue(streams.flat("") != streams.flat(new bytes(1)));
    bytes memory _most = new bytes(Codec.MAX_BYTES);
    bytes memory _over = new bytes(Codec.MAX_BYTES + 1);
    vm.expectRevert(TooLong.selector);
    streams.flat(_over);
    Machine m = machine();
    vm.expectRevert(TooLong.selector);
    m.post(_over, "");
    vm.expectRevert(TooLong.selector);
    m.post("", _over);
    vm.expectRevert(TooLong.selector);
    m.post(_over, _over);
    assertEq(m.messages(), 0);
    m.post(_most, "");
    m.post("", _most);
    m.post(_most, _most);
    assertEq(m.messages(), 3);
  }

  /// The contract's genesis and its inbox's chain are the reference's.
  function test_post_chains_as_the_reference () public {
    for (uint256 _session = 0; _session < 3; ++_session) {
      Machine m = machine();
      assertEq(m.configuration(), vm.parseJsonBytes32(json, ".genesis"));
      assertTrue(m.held(bytes32(0)), "the empty inbox");
      uint256 _count =
        vm.parseJsonUint(
          json,
          string.concat(".sessions[", vm.toString(_session), "].message_count")
        );
      for (uint256 k = 0; k < _count; ++k) {
        bytes memory _program =
          vm.parseJsonBytes(
            json, string.concat(message(_session, k), ".program")
          );
        bytes memory _input =
          vm.parseJsonBytes(
            json, string.concat(message(_session, k), ".input")
          );
        bytes32 _expected =
          vm.parseJsonBytes32(
            json, string.concat(message(_session, k), ".inbox")
          );
        assertFalse(m.held(_expected));

        // The log holds the message whole.
        vm.expectEmit(true, false, false, true, address(m));
        emit Machine.Posted(k, _expected, _program, _input);
        assertEq(m.post(_program, _input), _expected);
        assertEq(m.inbox(), _expected);
        assertTrue(m.held(_expected));
      }
      assertEq(m.messages(), _count);
    }
  }

  /**
    A machine's program id is the verifier's for its program and its domain is
    its chain and address; deployed at the reference's chain and address, it has
    the reference's domain and starts at the reference's genesis.
  */
  function test_domain_and_program () public {
    Program memory p = Program({
      iv: bytes32(uint256(7)),
      logBytecode: 18,
      root: bytes32(uint256(9)),
      logInvRate: 4
    });
    Machine m = new Machine(verifier, p);
    assertEq(m.programId(), verifier.programId(p));
    assertEq(m.domain(), Codec.domain(block.chainid, address(m)));

    // The reference's domain, at its chain and its address.
    address _where =
      address(bytes20(vm.parseJsonBytes(json, ".domain_contract")));
    vm.chainId(vm.parseJsonUint(json, ".domain_chain_id"));
    deployCodeTo("Machine.sol:Machine", abi.encode(verifier, p), _where);
    assertEq(Machine(_where).domain(), vm.parseJsonBytes32(json, ".domain"));
    assertEq(
      Machine(_where).configuration(), vm.parseJsonBytes32(json, ".genesis")
    );
  }

  /**
    A root's public input, as the tree's prover states it: from its domain, its
    span and its deferred claim.
  */
  function test_public_input_of_a_root () public view {
    string[2] memory _names = ["stubsettle", "stubleaf"];
    for (uint256 k = 0; k < _names.length; ++k) {
      string memory _root =
        vm.readFile(string.concat(TREE_DIR, _names[k], ".json"));
      bytes32 _statement =
        Codec.statement(
          vm.parseJsonBytes32(_root, ".domain"),
          vm.parseJsonBytes32(_root, ".before"),
          vm.parseJsonBytes32(_root, ".after"),
          vm.parseJsonBytes32(_root, ".inbox")
        );
      assertEq(_statement, vm.parseJsonBytes32(_root, ".statement"));
      uint256[] memory _claim = vm.parseJsonUintArray(_root, ".claim");
      bytes32 _iv = vm.parseJsonBytes32(_root, ".iv");
      assertEq(
        streams.publicInput(_iv, _statement, _claim),
        vm.parseJsonBytes32(_root, ".public_input")
      );
      _claim[_claim.length - 1] ^= 1;
      assertTrue(
        streams.publicInput(_iv, _statement, _claim) !=
        vm.parseJsonBytes32(_root, ".public_input")
      );
    }
  }

  /// With no verification behind it, nothing settles.
  function test_settle_refuses_without_a_verification () public {
    Machine m = machine();
    uint256[] memory _claim = new uint256[](23);
    vm.expectRevert(UnknownInbox.selector);
    m.settle(
      bytes32(uint256(5)), bytes32(uint256(6)), _claim, bytes32(uint256(1))
    );
    vm.expectRevert(NotVerified.selector);
    m.settle(bytes32(uint256(5)), bytes32(0), _claim, bytes32(uint256(1)));
    bytes32 _accumulator = m.post("+.", "");
    vm.expectRevert(NotVerified.selector);
    m.settle(bytes32(uint256(5)), _accumulator, _claim, bytes32(uint256(1)));
    assertEq(m.configuration(), vm.parseJsonBytes32(json, ".genesis"));
  }

  /**
    A transaction's gas for a post of `p` and `i`, modelled: what `post`
    executes on storage no earlier call warmed, the transaction's 21,000, and
    its calldata at four gas a zero byte and sixteen any other, or the calldata
    floor of ten and forty if that is more (EIP-7623). It leaves out the call's
    dispatch and what a later message's storage writes cost in a transaction of
    their own, a few thousand gas: the receipts of a chain are the measure
    (`artifacts/settle/reth`).

    @param _m The machine whose `post` to measure; its storage is cooled first.
    @param _p The message's program.
    @param _i The message's input.

    @return _ The modelled gas of the transaction.
    @return _ Whether the calldata floor set it.
  */
  function postGasOf (
    Metered _m,
    bytes memory _p,
    bytes memory _i
  ) private returns (uint256, bool) {
    vm.cool(address(_m));
    uint256 _execution = _m.metered(_p, _i);
    bytes memory _data = abi.encodeCall(_m.post, (_p, _i));
    uint256 _zeros;
    for (uint256 k = 0; k < _data.length; ++k) {
      if (_data[k] == 0) {
        ++_zeros;
      }
    }
    uint256 _standard =
      21_000 + 4 * _zeros + 16 * (_data.length - _zeros) + _execution;
    uint256 _floor = 21_000 + 10 * _zeros + 40 * (_data.length - _zeros);
    return _standard > _floor ? (_standard, false) : (_floor, true);
  }

  /**
    The same for a program and an input of these lengths, no byte of either
    zero.

    @param _m The machine whose `post` to measure.
    @param _program The program's length, in bytes.
    @param _input The input's length, in bytes.

    @return _ The modelled gas of the transaction.
    @return _ Whether the calldata floor set it.
  */
  function postGas (
    Metered _m,
    uint256 _program,
    uint256 _input
  ) private returns (uint256, bool) {
    bytes memory p = new bytes(_program);
    bytes memory i = new bytes(_input);
    for (uint256 k = 0; k < _program; ++k) {
      p[k] = "+";
    }
    for (uint256 k = 0; k < _input; ++k) {
      i[k] = "x";
    }
    return postGasOf(_m, p, i);
  }

  /**
    The longest message there is posts in one transaction, far under the cap;
    and from some length on a post costs its calldata's floor and nothing more.
  */
  function test_longest_message_in_one_transaction () public {
    Metered m = new Metered(verifier, Program({
        iv: bytes32(uint256(1)),
        logBytecode: 18,
        root: bytes32(uint256(2)),
        logInvRate: 4
      })
    );
    m.post("+", "");
    uint256[8] memory _lengths =
      [uint256(106), 1024, 2048, 4096, 8192, 16384, 24576, 32767];
    for (uint256 k = 0; k < _lengths.length; ++k) {
      (uint256 _gas, bool _floored) = postGas(m, _lengths[k], 0);
      console.log(
        "a program of %d bytes alone: %d gas modelled%s", _lengths[k], _gas,
        _floored ? ", the calldata floor" : ""
      );
    }
    (uint256 _both, bool _atFloor) = postGas(
      m, Codec.MAX_BYTES, Codec.MAX_BYTES
    );
    console.log(
      "a program and an input of %d bytes each: %d gas modelled",
      Codec.MAX_BYTES, _both
    );
    assertTrue(_atFloor, "the longest message costs its calldata's floor");
    assertLt(
      _both, TX_GAS_CAP / 4, "the longest message posts in one transaction"
    );

    // Its calldata is under what a node's pool takes in one transaction.
    assertLt(
      abi.encodeCall(
        m.post, (new bytes(Codec.MAX_BYTES), new bytes(Codec.MAX_BYTES))
      ).length, 131_072 - 1024
    );
  }
}


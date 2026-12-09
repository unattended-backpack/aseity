// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Codec } from "../src/machine/Codec.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title MachineTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The machine's words and hashes in the EVM against the reference machine's
  vectors (`cargo run --release -p machine`): what the inbox and the settlement
  contract will compute, they compute as the guest does.

  @custom:date December 9th, 2026.
*/
contract MachineTest is
  Test {

  /**
    The reference machine's vectors, written by `cargo run --release -p
    machine`.
  */
  string constant VECTORS = "../artifacts/phase2/vectors.json";

  /// The sessions the vectors hold.
  uint256 constant SESSIONS = 4;

  /// The text of `VECTORS`.
  string json;

  /// The words `g^n` for `n` below 256, from the vectors.
  bytes32[] powers;

  /// Reads the vectors and their table of powers once for every test.
  function setUp () public {
    json = vm.readFile(VECTORS);
    powers = vm.parseJsonBytes32Array(json, ".powers");
  }

  /**
    The tree's depth, every power `g^n` and every byte's opcode match the
    vectors; a pair puts its second power at the word's seventeenth byte.
  */
  function test_words () public view {
    assertEq(vm.parseJsonUint(json, ".depth"), Codec.DEPTH);
    uint256[] memory _opcodes = vm.parseJsonUintArray(json, ".opcodes");
    assertEq(powers.length, 256);
    for (uint256 n = 0; n < 256; ++n) {
      assertEq(Codec.power(n), powers[n], "power");
      assertEq(Codec.opcode(bytes1(uint8(n))), _opcodes[n], "opcode");
    }

    /*
      A pair holds two powers, the second from the word's seventeenth byte:
      `g^0` is one, not zero.
    */
    assertEq(
      Codec.pair(7, 0),
      bytes32(uint256(powers[7]) | (uint256(powers[0]) >> 128))
    );
    assertEq(
      Codec.pair(0, 7),
      bytes32(uint256(powers[0]) | (uint256(powers[7]) >> 128))
    );
  }

  /**
    Checks the vectors' chain of roots for a tree whose leaves are all `_leaf`:
    each root is the hash of two of the one below, and the top is what
    `Codec.root` gives with no leaves.

    @param _key The JSON key of the chain of roots, leaf first.
    @param _leaf The leaf every position of the tree holds.

    @return _ The tree's root.
  */
  function uniform (
    string memory _key,
    bytes32 _leaf
  ) private view returns (bytes32) {
    bytes32[] memory _roots = vm.parseJsonBytes32Array(json, _key);
    assertEq(_roots.length, Codec.DEPTH + 1);
    assertEq(_roots[0], _leaf);
    for (uint256 _height = 0; _height < Codec.DEPTH; ++_height) {
      assertEq(
        _roots[_height + 1], Codec.hash(_roots[_height], _roots[_height])
      );
    }
    bytes32 _top = _roots[Codec.DEPTH];
    assertEq(Codec.root(new bytes32[](0), _leaf), _top, "the empty tree");
    return _top;
  }

  /**
    The uniform trees of a tape, a program and an input, the genesis
    configuration's eight words, and its hash.
  */
  function test_genesis () public view {
    bytes32 _tape = uniform(".tape_uniform", Codec.power(0));
    uniform(".program_uniform", Codec.power(Codec.END));
    uniform(".input_uniform", bytes32(0));

    /*
      A tape of zeros, nothing consumed, nothing output, and the machine idle:
      mode 3.
    */
    bytes32[8] memory _words =
      [_tape, bytes32(0), bytes32(0), bytes32(0), bytes32(0), Codec.pair(0, 0),
      Codec.pair(3, 0), Codec.pair(0, 0)];
    bytes32[] memory _expected =
      vm.parseJsonBytes32Array(json, ".genesis_words");
    for (uint256 k = 0; k < 8; ++k) {
      assertEq(_words[k], _expected[k]);
    }
    assertEq(
      Codec.configuration(_words), vm.parseJsonBytes32(json, ".genesis")
    );
  }

  /**
    The JSON path of a field of one session.

    @param _session The session's index in the vectors.
    @param _key The field's key, from its leading dot.

    @return _ The path `.sessions[<_session>]<_key>`.
  */
  function at (
    uint256 _session,
    string memory _key
  ) private pure returns (string memory) {
    return string.concat(".sessions[", vm.toString(_session), "]", _key);
  }

  /**
    Every message's roots, as the machine builds them from the bytes posted when
    it consumes the message, and the inbox's chain, which is over the digests of
    those bytes.
  */
  function test_messages () public view {
    for (uint256 _session = 0; _session < SESSIONS; ++_session) {
      uint256 _count = vm.parseJsonUint(json, at(_session, ".message_count"));
      bytes32 _inbox;
      for (uint256 m = 0; m < _count; ++m) {
        string memory _message =
          at(_session, string.concat(".messages[", vm.toString(m), "]"));
        bytes memory _program =
          vm.parseJsonBytes(json, string.concat(_message, ".program"));
        bytes memory _input =
          vm.parseJsonBytes(json, string.concat(_message, ".input"));
        assertLe(_program.length, Codec.MAX_BYTES);
        assertLe(_input.length, Codec.MAX_BYTES);
        bytes32[] memory _leaves = new bytes32[](_program.length);
        for (uint256 k = 0; k < _program.length; ++k) {
          _leaves[k] = powers[Codec.opcode(_program[k])];
        }
        bytes32 _programRoot = Codec.root(_leaves, powers[Codec.END]);
        _leaves = new bytes32[](_input.length);
        for (uint256 k = 0; k < _input.length; ++k) {
          _leaves[k] = powers[uint8(_input[k])];
        }
        bytes32 _inputRoot = Codec.root(_leaves, bytes32(0));
        assertEq(
          _programRoot,
          vm.parseJsonBytes32(json, string.concat(_message, ".program_root"))
        );
        assertEq(
          _inputRoot,
          vm.parseJsonBytes32(json, string.concat(_message, ".input_root"))
        );
        bytes32 _commitment =
          Codec.hash(
            vm.parseJsonBytes32(
              json, string.concat(_message, ".program_digest")
            ),
            vm.parseJsonBytes32(json, string.concat(_message, ".input_digest"))
          );
        assertEq(
          _commitment,
          vm.parseJsonBytes32(json, string.concat(_message, ".commitment"))
        );
        _inbox = Codec.hash(_inbox, _commitment);
        assertEq(
          _inbox, vm.parseJsonBytes32(json, string.concat(_message, ".inbox"))
        );
      }

      /*
        The machine consumed them all: its configuration holds the inbox's last
        accumulator.
      */
      assertEq(
        vm.parseJsonBytes32Array(json, at(_session, ".config_words"))[4], _inbox
      );
    }
  }

  /**
    The last configuration of every session: its hash, the bytes it output, and
    the tape its root commits to.
  */
  function test_configurations () public view {
    for (uint256 _session = 0; _session < SESSIONS; ++_session) {
      bytes32[] memory _words =
        vm.parseJsonBytes32Array(json, at(_session, ".config_words"));
      bytes32[8] memory _eight;
      for (uint256 k = 0; k < 8; ++k) {
        _eight[k] = _words[k];
      }
      assertEq(
        Codec.configuration(_eight),
        vm.parseJsonBytes32(json, at(_session, ".config"))
      );
      bytes memory _output = vm.parseJsonBytes(json, at(_session, ".output"));
      bytes32 _accumulator;
      for (uint256 k = 0; k < _output.length; ++k) {
        _accumulator = Codec.hash(_accumulator, powers[uint8(_output[k])]);
      }
      assertEq(_accumulator, _words[1], "the output");

      /*
        The tape: its last cell that is not zero bounds the leaves to give, the
        rest is padding.
      */
      uint256[] memory _index =
        vm.parseJsonUintArray(json, at(_session, ".cell_index"));
      uint256[] memory _value =
        vm.parseJsonUintArray(json, at(_session, ".cell_value"));
      bytes32[] memory _leaves =
        new bytes32[](_index.length == 0 ? 0 : _index[_index.length - 1] + 1);
      for (uint256 k = 0; k < _leaves.length; ++k) {
        _leaves[k] = powers[0];
      }
      for (uint256 k = 0; k < _index.length; ++k) {
        _leaves[_index[k]] = powers[_value[k]];
      }
      assertEq(Codec.root(_leaves, powers[0]), _words[0], "the tape");
    }
    assertEq(
      string(vm.parseJsonBytes(json, at(0, ".output"))), "Hello World!\n"
    );
  }

  /**
    Every cut of every session: its six counters rebuild its last three words,
    and its eight words its hash. The counters reach the tape's last cell and
    the whole budget.
  */
  function test_cuts () public view {
    uint256 _largest;
    for (uint256 _session = 0; _session < SESSIONS; ++_session) {
      bytes32[] memory _config =
        vm.parseJsonBytes32Array(json, at(_session, ".cut_config"));
      bytes32[] memory _inbox =
        vm.parseJsonBytes32Array(json, at(_session, ".cut_inbox"));
      bytes32[] memory _words =
        vm.parseJsonBytes32Array(json, at(_session, ".cut_words"));
      uint256[] memory _dp =
        vm.parseJsonUintArray(json, at(_session, ".cut_dp"));
      uint256[] memory _ip =
        vm.parseJsonUintArray(json, at(_session, ".cut_ip"));
      uint256[] memory _mode =
        vm.parseJsonUintArray(json, at(_session, ".cut_mode"));
      uint256[] memory _depth =
        vm.parseJsonUintArray(json, at(_session, ".cut_depth"));
      uint256[] memory _cursor =
        vm.parseJsonUintArray(json, at(_session, ".cut_cursor"));
      uint256[] memory _steps =
        vm.parseJsonUintArray(json, at(_session, ".cut_steps"));
      assertEq(_words.length, 8 * _config.length);
      for (uint256 k = 0; k < _config.length; ++k) {
        bytes32[8] memory _eight;
        for (uint256 w = 0; w < 5; ++w) {
          _eight[w] = _words[8 * k + w];
        }
        _eight[5] = Codec.pair(_dp[k], _ip[k]);
        _eight[6] = Codec.pair(_mode[k], _depth[k]);
        _eight[7] = Codec.pair(_cursor[k], _steps[k]);
        for (uint256 w = 5; w < 8; ++w) {
          assertEq(_eight[w], _words[8 * k + w], "a word of counters");
        }
        assertEq(_eight[4], _inbox[k]);
        assertEq(Codec.configuration(_eight), _config[k]);
        if (_dp[k] > _largest) {
          _largest = _dp[k];
        }
        if (_ip[k] > _largest) {
          _largest = _ip[k];
        }
        if (_steps[k] > _largest) {
          _largest = _steps[k];
        }
      }
    }
    assertEq(_largest, vm.parseJsonUint(json, ".budget"));
  }

  /**
    What posting Hello World costs the inbox, which maps each byte to its
    opcode's word and builds the program's tree: with the words computed, and
    with the ten of them at hand.
  */
  function test_gas_of_posting () public view {
    bytes memory _program =
      vm.parseJsonBytes(json, at(0, ".messages[0].program"));
    bytes32 _expected =
      vm.parseJsonBytes32(json, at(0, ".messages[0].program_root"));
    uint256 _spent = gasleft();
    bytes32[] memory _leaves = new bytes32[](_program.length);
    for (uint256 k = 0; k < _program.length; ++k) {
      _leaves[k] = Codec.power(Codec.opcode(_program[k]));
    }
    bytes32 _computed = Codec.root(_leaves, Codec.power(Codec.END));
    _spent -= gasleft();
    assertEq(_computed, _expected);
    console.log(
      "Hello World, %d bytes: %d gas with each word computed", _program.length,
      _spent
    );
    bytes32[] memory _table = new bytes32[](10);
    for (uint256 n = 0; n < 10; ++n) {
      _table[n] = powers[n];
    }
    _spent = gasleft();
    _leaves = new bytes32[](_program.length);
    for (uint256 k = 0; k < _program.length; ++k) {
      _leaves[k] = _table[Codec.opcode(_program[k])];
    }
    _computed = Codec.root(_leaves, _table[Codec.END]);
    _spent -= gasleft();
    assertEq(_computed, _expected);
    console.log(
      "Hello World, %d bytes: %d gas with the words in a table",
      _program.length, _spent
    );
  }

  /// A session cut into proofs: each states the step from one cut to the next.
  function test_statements () public view {
    bytes32 _domain =
      Codec.domain(
        vm.parseJsonUint(json, ".domain_chain_id"),
        vm.parseJsonAddress(json, ".domain_contract")
      );
    assertEq(_domain, vm.parseJsonBytes32(json, ".domain"));
    assertEq(
      _domain,
      keccak256(
        abi.encode(
          vm.parseJsonUint(json, ".domain_chain_id"),
          vm.parseJsonAddress(json, ".domain_contract")
        )
      )
    );
    for (uint256 _session = 0; _session < SESSIONS; ++_session) {
      bytes32[] memory _config =
        vm.parseJsonBytes32Array(json, at(_session, ".cut_config"));
      bytes32[] memory _inbox =
        vm.parseJsonBytes32Array(json, at(_session, ".cut_inbox"));
      bytes32[] memory _statement =
        vm.parseJsonBytes32Array(json, at(_session, ".statement"));
      assertEq(_statement.length + 1, _config.length);
      assertEq(_config[0], vm.parseJsonBytes32(json, ".genesis"));
      assertEq(
        _config[_config.length - 1],
        vm.parseJsonBytes32(json, at(_session, ".config"))
      );
      for (uint256 k = 0; k < _statement.length; ++k) {
        assertEq(
          Codec.statement(_domain, _config[k], _config[k + 1], _inbox[k + 1]),
          _statement[k]
        );
      }
    }
  }
}


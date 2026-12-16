// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { BytecodeShape, ProgramRoot, ProgramClaim } from "./Errors.sol";
import { F } from "./F.sol";
import { Ph } from "./S.sol";
import { IStage, Init } from "./Stage.sol";

/**
  A program known by a commitment to its stacked bytecode in place of the
  bytecode (`lib.rs`, `ProgramCommitment`): its Fiat-Shamir IV, its log size in
  instructions, and the level-0 Merkle root of the stacked bytecode committed as
  a full stack at rate `2^-logInvRate`. Nothing here checks one against a
  bytecode: whoever relies on a verification names the program by the hash of
  all four (`programId`) and must have checked them once, off chain.

  @param iv The program's Fiat-Shamir IV.
  @param logBytecode The log of the program's size in instructions.
  @param root The level-0 Merkle root of the stacked bytecode.
  @param logInvRate The log of the inverse rate `root` is committed at.
*/
struct Program {
  bytes32 iv;
  uint256 logBytecode;
  bytes32 root;
  uint256 logInvRate;
}

/// No program is registered under the IV.
error UnknownProgram ();

/// A session of that name was opened before: it is open, or it verified.
error SessionExists ();

/// The state or the slices sent are not the ones the session stands at.
error WrongSession ();

/**
  The verification ended with pinned chunks of the proof unread, or ran out of
  them before it ended.
*/
error ChunksMismatch ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Verifier
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Verifies leanVM execution proofs across transactions. No owner, no upgrade, no
  authority from `msg.sender`: anyone may register a program, open a
  verification and advance it, and none of them can change its outcome.

  A proof is sent in chunks, each a slice of its front bytes and a slice of its
  back bytes, the bytes one transaction's units read. `open` pins every chunk,
  and how many units read it, by one hash, the head of a chain: `link_k =
  keccak256(keccak256(front_k), keccak256(back_k), units_k, link_(k+1))`, zero
  after the last. Storage holds one word a session: the hash of the verifier's
  state and of the link of the next chunk. `advance` takes that state and that
  chunk as calldata, runs the units on them and stores the hash of what they
  leave. A session has one next transaction, whoever sends it: the units are
  pinned with the bytes, since a unit that reads no bytes could otherwise be
  left off, and the chunk after it would then fit no stage.

  @custom:date December 16th, 2026.
*/
contract Verifier {

  /**
    A program registered by its bytecode.

    @param iv The program's Fiat-Shamir IV, its name from here on.
    @param logBytecode The log of its size in instructions.
  */
  event Registered (
    bytes32 indexed iv,
    uint256 logBytecode
  );

  /**
    A verification opened, by `open` or `openCommitted`.

    @param id The session's name.
    @param iv The program's Fiat-Shamir IV.
    @param publicInput The public input the proof is of.
    @param link The head of the chain that pins the proof's chunks.
  */
  event Opened (
    bytes32 indexed id,
    bytes32 indexed iv,
    bytes32 publicInput,
    bytes32 link
  );

  /**
    A session verified: its last unit accepted the proof, with nothing of it
    left unread.

    @param id The session's name.
  */
  event Verified (
    bytes32 indexed id
  );

  /**
    The stage of the announced sizes, the commitment and the bus (`StageBus`):
    phases `ANNOUNCE` to `BUS_TAIL`.
  */
  IStage public immutable BUS;

  /**
    The stage of the table sumcheck (`StageTables`): phases `TABLE_HEAD` to
    `TABLE_ROW`.
  */
  IStage public immutable TABLES;

  /**
    The stage of KECCAK validity (`StageKeccak`): phases `K_HEAD` to `K_SLICES`.
  */
  IStage public immutable KECCAK;

  /**
    The stage of the ring switch and the stacked opening's batching
    (`StageRing`): phases `RING_HEAD` to `BATCH`.
  */
  IStage public immutable RING;

  /// The stage of WHIR's levels (`StageWhir`): phases `W_FOLD` to `W_CLIMB`.
  IStage public immutable WHIR;

  /**
    The stage of WHIR's terminal and the program's bytecode (`StageEnd`): every
    phase from `T_SUMCHECK` on.
  */
  IStage public immutable END;

  /// A session that verified: no state hashes to this.
  bytes32 internal constant VERIFIED = bytes32(uint256(1));

  /// A registered program's log size in instructions, plus one.
  mapping (
    bytes32 _iv => uint256 _logSizePlusOne
  ) public programs;

  /**
    Each session's one word of storage.

    @custom:param A session's name (`sessionId`, `committedSessionId`).

    @custom:return The seal of the state the session stands at and the link of
      its next chunk (`seal`); `VERIFIED` once it verified; zero if it was never
      opened.
  */
  mapping (
    bytes32 _id => bytes32 _seal
  ) public sessions;

  /**
    Fix the six stages, in the order the verifier runs them. Nothing can replace
    one after.

    @param _bus The stage `BUS`.
    @param _tables The stage `TABLES`.
    @param _keccak The stage `KECCAK`.
    @param _ring The stage `RING`.
    @param _whir The stage `WHIR`.
    @param _end The stage `END`.
  */
  constructor (
    IStage _bus,
    IStage _tables,
    IStage _keccak,
    IStage _ring,
    IStage _whir,
    IStage _end
  ) {
    (BUS, TABLES, KECCAK, RING, WHIR, END) = (_bus, _tables, _keccak, _ring,
    _whir, _end);
  }

  /**
    Register a program by its stacked bytecode, the words little-endian: its
    Fiat-Shamir IV names it from here on. Rejects a bytecode that is not the
    encoding of a program (`bytecode.rs`,
    `is_valid_encoding_of_a_leanisa_program`).

    @param _bytecode The stacked bytecode: sixteen slots, slot by slot, a
      little-endian word per instruction, a power of two instructions.

    @return _ The program's Fiat-Shamir IV.
  */
  function register (
    bytes calldata _bytecode
  ) external returns (bytes32) {
    bytes32 _ivOutput;
    unchecked {
      uint256 _slots = 1 << Tables.BUS_BITS;
      uint256 n = _bytecode.length / (8 * _slots);
      if (
        n == 0 || n & (n - 1) != 0 || _bytecode.length != 8 * _slots * n
        || n > (1 << Tables.MAX_LOG_BYTECODE)
      ) {
        revert BytecodeShape();
      }
      for (uint256 _pc = 0; _pc < n; ++_pc) {

        /*
          The instruction's sixteen slots, slot `s` in bits `64 s` on: all at
          most one bit but the operands.
        */
        uint256[16] memory _slot;
        for (uint256 s = 0; s < _slots; ++s) {
          uint256 _word;
          uint256 _from = 8 * (s * n + _pc);
          assembly ("memory-safe") {
            _word := shr(192, calldataload(add(_bytecode.offset, _from)))
          }
          _slot[s] = F.swap64(_word);
        }
        bool _ok = _slot[0] == 0 && _slot[1] == 0 && _slot[2] == 0;
        uint256 _zeroFrom = 7;
        uint256 _opcode = _slot[3];
        if (_opcode == 1 << 3) {

          // DEREF: at most one of its two flags.
          _ok = _ok && _slot[7] <= 1 && _slot[8] <= 1
          && _slot[7] + _slot[8] <= 1;
          _zeroFrom = 9;
        } else if (_opcode == 1 << 5) {

          // KECCAK: ten offsets, then its flag word.
          _ok = _ok && keccakFlagsAreValid(_slot[14]);
          _zeroFrom = 15;
        } else if (_opcode == 1 << 2) {

          // SET: its offset and the three limbs of its constant.
          _zeroFrom = 8;
        } else {
          _ok = _ok
          && (_opcode == 1 || _opcode == 2 || _opcode == 4 || _opcode == 16);
        }
        for (uint256 s = _zeroFrom; s < _slots; ++s) {
          _ok = _ok && _slot[s] == 0;
        }
        if (!_ok) {
          revert BytecodeShape();
        }
      }
      _ivOutput = keccak256(abi.encodePacked(Tables.TAG, _bytecode));
      uint256 _logBytecode;
      while ((1 << _logBytecode) < n) ++_logBytecode;
      programs[_ivOutput] = _logBytecode + 1;
      emit Registered(_ivOutput, _logBytecode);
    }
    return _ivOutput;
  }

  /**
    A `KECCAK`'s flag word is one the VM gives meaning to (`bytecode.rs`,
    `keccak_flags_are_valid`). Bit 0 reads the message cells in the odd layout,
    bit 1 writes the state in the odd layout, bit 2 reads the value slots, and
    the write mode is bit 3 (the whole state), bit 4 (its first two cells) or
    one of bits 5 to 12 (a placed write). No bit from `KECCAK_FLAGS` on; exactly
    one write mode; the odd output layout only for the whole state; the value
    slots only in the even message layout.

    @param _word The flag word.

    @return _ Whether the word is valid.
  */
  function keccakFlagsAreValid (
    uint256 _word
  ) private pure returns (bool) {
    unchecked {
      uint256 _places = (_word >> 5) & 0xff;
      uint256 _modes = (_places == 0 ? 0 : 1) + ((_word >> 3) & 1) + (
        (_word >> 4) & 1
      );
      return _word >> Tables.KECCAK_FLAGS == 0
        && _places & (_places - 1) == 0
        && _modes == 1
        && ((_word >> 1) & 1 == 0 || (_word >> 3) & 1 == 1)
        && (_word & 1 == 0 || (_word >> 2) & 1 == 0);
    }
  }

  /**
    A session's name: the program, the public input and the proof's chunks.

    @param _iv The program's Fiat-Shamir IV.
    @param _publicInput The public input.
    @param _link The head of the chain that pins the proof's chunks.

    @return _ The session's name.
  */
  function sessionId (
    bytes32 _iv,
    bytes32 _publicInput,
    bytes32 _link
  ) public pure returns (bytes32) {
    return keccak256(abi.encode(_iv, _publicInput, _link));
  }

  /**
    The word a session stores: where it stands and what it reads next.

    @param _stateHash The hash of the encoded state the session stands at.
    @param _link The link of the next chunk.

    @return _ The session's seal.
  */
  function seal (
    bytes32 _stateHash,
    bytes32 _link
  ) private pure returns (bytes32) {
    return keccak256(abi.encode(_stateHash, _link));
  }

  /**
    The state every verification of `iv` on `publicInput` starts from.

    @param _iv The program's Fiat-Shamir IV. Reverts unless it is registered.
    @param _publicInput The public input.

    @return _ The encoded state, phase `ANNOUNCE`.
  */
  function initialState (
    bytes32 _iv,
    bytes32 _publicInput
  ) public view returns (bytes memory) {
    uint256 _program = programs[_iv];
    if (_program == 0) {
      revert UnknownProgram();
    }
    return Init.state(_iv, _program - 1, _publicInput);
  }

  /**
    Open a verification of a proof that the program `iv` ran on `publicInput`,
    its chunks pinned by `link`.

    @param _iv The program's Fiat-Shamir IV. Reverts unless it is registered.
    @param _publicInput The public input.
    @param _link The head of the chain that pins the proof's chunks.

    @return _ The session's name. Reverts if it was opened before.
  */
  function open (
    bytes32 _iv,
    bytes32 _publicInput,
    bytes32 _link
  ) external returns (bytes32) {
    bytes32 _id = sessionId(_iv, _publicInput, _link);
    if (sessions[_id] != 0) {
      revert SessionExists();
    }
    sessions[_id] = seal(keccak256(initialState(_iv, _publicInput)), _link);
    emit Opened(_id, _iv, _publicInput, _link);
    return _id;
  }

  /**
    The stage that runs a phase's units.

    @param _phase A phase (`Ph`).

    @return _ The stage, `END` for every phase past `W_CLIMB`.
  */
  function stageOf (
    uint256 _phase
  ) public view returns (IStage) {
    if (_phase <= Ph.BUS_TAIL) {
      return BUS;
    }

    if (_phase <= Ph.TABLE_ROW) {
      return TABLES;
    }

    if (_phase <= Ph.K_SLICES) {
      return KECCAK;
    }

    if (_phase <= Ph.BATCH) {
      return RING;
    }

    if (_phase <= Ph.W_CLIMB) {
      return WHIR;
    }
    return END;
  }

  /**
    The phase of an encoded state: its first field.

    @param _state An encoded state.

    @return _ Its phase (`Ph`).
  */
  function phaseOf (
    bytes calldata _state
  ) public pure returns (uint256) {
    return uint256(bytes32(_state[32:64]));
  }

  /**
    Run session `id`'s next pinned chunk: `units` units from `state`, on its two
    slices. `nextLink` is the link of the chunk after it. `aux` is the program's
    bytecode for the last unit, which checks it against the IV, and empty
    before.

    @param _id The session's name.
    @param _state The encoded state the session stands at.
    @param _front The chunk's slice of the proof's front bytes, read forward.
    @param _back The chunk's slice of the proof's back bytes, read from its end.
    @param _aux The program's stacked bytecode for the last unit; empty before.
    @param _units How many units the chunk runs.
    @param _nextLink The link of the next chunk, zero after the last.
  */
  function advance (
    bytes32 _id,
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    bytes calldata _aux,
    uint256 _units,
    bytes32 _nextLink
  ) external {
    bytes32 _chunk =
      keccak256(
        abi.encode(keccak256(_front), keccak256(_back), _units, _nextLink)
      );
    if (sessions[_id] != seal(keccak256(_state), _chunk)) {
      revert WrongSession();
    }
    bytes memory _next =
      stageOf(phaseOf(_state)).run(_state, _front, _back, _aux, _units);
    uint256 _phase;
    assembly ("memory-safe") {
      _phase := mload(add(_next, 64))
    }
    if (_phase == Ph.DONE) {

      // The cursors meet, nothing of the proof left unread.
      if (_nextLink != 0) {
        revert ChunksMismatch();
      }
      sessions[_id] = VERIFIED;
      emit Verified(_id);
    } else {
      if (_nextLink == 0) {
        revert ChunksMismatch();
      }
      sessions[_id] = seal(keccak256(_next), _nextLink);
    }
  }

  /**
    The name of a program known by a commitment: the hash of its four words.
    Programs known by a commitment use the same sessions and the same `advance`;
    the verification ends with an opening of the program's commitment in place
    of the pass over its bytecode, at the point the proof's own bus leaves and
    at one more claim the caller names. For a root of the proof tree, that claim
    is the one its statement defers.

    @param _program The program.

    @return _ Its name.
  */
  function programId (
    Program calldata _program
  ) public pure returns (bytes32) {
    return keccak256(
      abi.encode(
        _program.iv, _program.logBytecode, _program.root, _program.logInvRate
      )
    );
  }

  /**
    The name of a claim on a program's stacked bytecode: its point, then its
    value, a word each.

    @param _claim The claim: the point's coordinates, then the value.

    @return _ The claim's name.
  */
  function claimId (
    uint256[] calldata _claim
  ) public pure returns (bytes32) {
    return keccak256(abi.encode(_claim));
  }

  /**
    A committed program's session's name: the program, the public input, the
    claim and the proof's chunks.

    @param _program The program's name (`programId`).
    @param _publicInput The public input.
    @param _claim The claim's name (`claimId`).
    @param _link The head of the chain that pins the proof's chunks.

    @return _ The session's name.
  */
  function committedSessionId (
    bytes32 _program,
    bytes32 _publicInput,
    bytes32 _claim,
    bytes32 _link
  ) public pure returns (bytes32) {
    return keccak256(abi.encode(_program, _publicInput, _claim, _link));
  }

  /**
    The state every verification of `program` on `publicInput` and `claim`
    starts from.

    @param _program The program. Reverts on a zero root or a log size above
      `MAX_LOG_BYTECODE`.
    @param _publicInput The public input.
    @param _claim The claim on the stacked bytecode: `logBytecode + BUS_BITS`
      coordinates, then the value, each an element of the field.

    @return _ The encoded state, phase `ANNOUNCE`.
  */
  function initialStateCommitted (
    Program calldata _program,
    bytes32 _publicInput,
    uint256[] calldata _claim
  ) public pure returns (bytes memory) {
    unchecked {
      if (_program.root == 0) {
        revert ProgramRoot();
      }
      if (_program.logBytecode > Tables.MAX_LOG_BYTECODE) {
        revert BytecodeShape();
      }

      /*
        A point of the stacked bytecode and a value, each an element of the
        field.
      */
      if (_claim.length != _program.logBytecode + Tables.BUS_BITS + 1) {
        revert ProgramClaim();
      }
      for (uint256 k = 0; k < _claim.length; ++k) {
        if (_claim[k] >> 128 != 0) {
          revert ProgramClaim();
        }
      }
      return Init.committed(
        _program.iv, _program.logBytecode, _program.root, _program.logInvRate,
        _publicInput, _claim
      );
    }
  }

  /**
    Open a verification of a proof that `program` ran on `publicInput` and that
    its stacked bytecode takes the value `claim` names at the point it names,
    the proof's chunks pinned by `link`.

    @param _program The program.
    @param _publicInput The public input.
    @param _claim The claim on the stacked bytecode: the point's coordinates,
      then the value.
    @param _link The head of the chain that pins the proof's chunks.

    @return _ The session's name. Reverts if it was opened before.
  */
  function openCommitted (
    Program calldata _program,
    bytes32 _publicInput,
    uint256[] calldata _claim,
    bytes32 _link
  ) external returns (bytes32) {
    bytes32 _id =
      committedSessionId(
        programId(_program), _publicInput, claimId(_claim), _link
      );
    if (sessions[_id] != 0) {
      revert SessionExists();
    }
    sessions[_id] = seal(
      keccak256(initialStateCommitted(_program, _publicInput, _claim)), _link
    );
    emit Opened(_id, _program.iv, _publicInput, _link);
    return _id;
  }

  /**
    Whether a proof that the program `program` names ran on `publicInput`, with
    the claim `claim` names on its bytecode, sent in the chunks `link` pins,
    verified.

    @param _program The program's name (`programId`).
    @param _publicInput The public input.
    @param _claim The claim's name (`claimId`).
    @param _link The head of the chain that pins the proof's chunks.

    @return _ Whether the session verified.
  */
  function verifiedCommitted (
    bytes32 _program,
    bytes32 _publicInput,
    bytes32 _claim,
    bytes32 _link
  ) external view returns (bool) {
    return sessions[committedSessionId(_program, _publicInput, _claim, _link)]
     ==
    VERIFIED;
  }

  /**
    Whether a proof that the program `iv` ran on `publicInput`, sent in the
    chunks `link` pins, verified.

    @param _iv The program's Fiat-Shamir IV.
    @param _publicInput The public input.
    @param _link The head of the chain that pins the proof's chunks.

    @return _ Whether the session verified.
  */
  function verified (
    bytes32 _iv,
    bytes32 _publicInput,
    bytes32 _link
  ) external view returns (bool) {
    return sessions[sessionId(_iv, _publicInput, _link)] == VERIFIED;
  }
}


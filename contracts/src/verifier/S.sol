// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { AnnouncedTableSizes, WhirShape, QueryCountLadder, CommittedSize } from
  "./Errors.sol";
import { F } from "./F.sol";
import { P } from "./P.sol";

/**
  What a verification carries from one transaction to the next. A stage is a
  pure function of this and two slices of the proof. Every element of E takes
  one word.

  @param phase The unit to run next (`Ph`), and two counters it reads.
  @param i The first counter: the GKR depth left, the table, the Keccak layer or
    the glue record's position, by unit.
  @param j The second counter: the glue unit's query index.
  @param sponge The Fiat-Shamir sponge (`T.store`).
  @param head Named scalars (`Hd`).
  @param oodz The commitment's out-of-domain point.
  @param zeta The bus GKR's point zeta.
  @param bslot The bytecode sumcheck's slot point.
  @param tpoint The table sumcheck's point.
  @param vals The claimed values on the stack, in batch order (`Vl`).
  @param ring The ring switch's point, then its 64 Frobenius coefficients.
  @param alphas WHIR's fold challenges alpha, every level's.
  @param glue WHIR's glued claims, a record per non-final level (`StageWhir`).
  @param w What only the running stage reads.
  @param x Like `w`, what only the running stage reads.
  @param y Like `w`, what only the running stage reads.
  @param defer For a program known by its commitment: the caller's claim on the
    stacked bytecode, its point then its value, which the program opening
    discharges with the bus's own. Empty for a program known by its bytecode.
*/
struct State {
  uint256 phase;
  uint256 i;
  uint256 j;
  uint256[] sponge;
  uint256[] head;
  uint256[] oodz;
  uint256[] zeta;
  uint256[] bslot;
  uint256[] tpoint;
  uint256[] vals;
  uint256[] ring;
  uint256[] alphas;
  uint256[] glue;
  uint256[] w;
  uint256[] x;
  uint256[] y;
  uint256[] defer;
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Ph
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The units, in the order the verifier runs them.

  @custom:date December 9th, 2026.
*/
library Ph {

  /**
    Bus: the announced sizes and log inverse rate, then the commitment's root
    and its out-of-domain sample.
  */
  uint256 internal constant ANNOUNCE = 0;

  /**
    Bus: the grind and the fingerprint `(weights, beta)`, then the GKR's roots.
  */
  uint256 internal constant BUS_HEAD = 1;

  /// Bus: one step of the batched GKR, run until the trees' depth is spent.
  uint256 internal constant GKR = 2;

  /**
    Bus: the framework blocks' columns at zeta, the bytecode's share and its
    sumcheck, then what the tables owe each tree.
  */
  uint256 internal constant BUS_TAIL = 3;

  /// Tables: the batching challenge, then the table sumcheck's rounds.
  uint256 internal constant TABLE_HEAD = 4;

  /**
    Tables: one table's columns at its point. After the last table, the terminal
    check, then the public input's claims.
  */
  uint256 internal constant TABLE_ROW = 5;

  /**
    Keccak: the word challenges that batch the table's claims on its output and
    input words, then the first claim, a random combination of every segment's
    output at the table's point.
  */
  uint256 internal constant K_HEAD = 6;

  /// Keccak: a layer, first part. The product polynomial must carry the claim.
  uint256 internal constant K_PRODUCT = 7;

  /**
    Keccak: a layer, second part. The sumchecks over the pack and segment, then
    over the bit position.
  */
  uint256 internal constant K_SUMCHECK = 8;

  /**
    Keccak: a layer, third part. The evaluations against the sumcheck, then the
    claims on the round's state and input. Back to `K_PRODUCT` until
    `KECCAK_DEPTH` layers are done.
  */
  uint256 internal constant K_WEIGHTS = 9;

  /**
    Keccak: the one opening of q_keccak, the inputs', the committed outputs' and
    the input words' claims batched: its sumcheck and its 64 slices.
  */
  uint256 internal constant K_OPEN = 10;

  /**
    Keccak: the weight the last claim puts on each of q_keccak's 64 slices at
    the opening's slot point.
  */
  uint256 internal constant K_ROW = 11;

  /**
    Keccak: the opening's check, the slices against the three claims' weights
    on them.
  */
  uint256 internal constant K_SLICES = 12;

  /**
    Ring switch: the grind that covers the map's challenges and the batching
    challenge.
  */
  uint256 internal constant RING_HEAD = 13;

  /**
    Ring switch: the map's target over the slices, and its coefficients as a
    Frobenius sum.
  */
  uint256 internal constant RING_MAP = 14;

  /**
    Ring switch: the stacked opening's batching challenge. The ring-switched
    claim leads the batch, the column claims follow, the out-of-domain claim
    ends it.
  */
  uint256 internal constant BATCH = 15;

  /// WHIR: a level's fold rounds.
  uint256 internal constant W_FOLD = 16;

  /// WHIR: a level, from its folds to its query positions.
  uint256 internal constant W_HEAD = 17;

  /// WHIR: one opened row, its leaf's hash and its fold at its domain point.
  uint256 internal constant W_ROW = 18;

  /**
    WHIR: a level's Merkle paths, from the opened leaves to the root. Then the
    level's queries join the claim.
  */
  uint256 internal constant W_CLIMB = 19;

  /**
    Terminal: the final level's closing sumcheck over the low part of the folded
    lane.
  */
  uint256 internal constant T_SUMCHECK = 20;

  /**
    Terminal: the ring-switched claim's weight. Skipped in the program's
    opening.
  */
  uint256 internal constant T_RING = 21;

  /**
    Terminal: the column claims' weights and the out-of-domain one, each scaled
    by its power of the batching challenge.
  */
  uint256 internal constant T_CLAIMS = 22;

  /**
    Terminal: each level's glued claims at the terminal point. The last glue
    unit makes the terminal check.
  */
  uint256 internal constant T_GLUE = 23;

  /// unused: the last glue unit makes the terminal check
  uint256 internal constant T_CHECK = 24;

  /**
    For a program known by its bytecode: the bus's bytecode claim, against the
    stacked bytecode sent as `aux`.
  */
  uint256 internal constant BYTECODE = 25;

  /// Verified: no unit is left.
  uint256 internal constant DONE = 26;

  /**
    For a program known by its commitment, in place of `BYTECODE`: the caller's
    claim as the proof carries it, the commitment's root and its out-of-domain
    point. With `PROGRAM_BATCH`, after which the WHIR units and the terminal's
    run a second time.
  */
  uint256 internal constant PROGRAM = 27;

  /**
    The rest of it: the sample's value, the opening's grind and the batching
    challenge.
  */
  uint256 internal constant PROGRAM_BATCH = 28;
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Hd
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The named scalars of `State.head`.

  @custom:date December 9th, 2026.
*/
library Hd {

  /// The program's Fiat-Shamir IV.
  uint256 internal constant IV = 0;

  /// The public input.
  uint256 internal constant PUBLIC_INPUT = 1;

  /// The program's log size in instructions.
  uint256 internal constant LOG_BYTECODE = 2;

  /// The memory's log size, announced.
  uint256 internal constant LOG_MEMORY = 3;

  /// The six announced row counts, from here.
  uint256 internal constant ROWS = 4;

  /**
    WHIR's log inverse rate for the opening under way: the announced one, then
    `PROGRAM_RATE` for the program's.
  */
  uint256 internal constant LOG_INV_RATE = 10;

  /// The root the next Merkle opening is checked against.
  uint256 internal constant ROOT = 11;

  /// The commitment's out-of-domain value.
  uint256 internal constant OOD_VALUE = 12;

  /// The running claim of whichever reduction is under way.
  uint256 internal constant CLAIM = 13;

  /**
    The value of the bus's claim on the bytecode, which `BYTECODE` or the
    program opening discharges.
  */
  uint256 internal constant BYTECODE_VALUE = 14;

  /// The count tree's GKR root, which must be nonzero.
  uint256 internal constant COUNT_ROOT = 15;

  /// The challenge the public input's claims are taken at.
  uint256 internal constant PUBLIC_CHALLENGE = 16;

  /// The stacked opening's batching challenge.
  uint256 internal constant GAMMA = 17;

  /// Scalars only the running stage reads.
  uint256 internal constant A = 18;

  /// Like `A`, a scalar only the running stage reads.
  uint256 internal constant B = 19;

  /// Like `A`, a scalar only the running stage reads.
  uint256 internal constant C = 20;

  /// Like `A`, a scalar only the running stage reads.
  uint256 internal constant D = 21;

  /**
    The commitment to the program's stacked bytecode and its log inverse rate,
    or zeros for a program known by its bytecode.
  */
  uint256 internal constant PROGRAM_ROOT = 22;

  /// The program commitment's log inverse rate (see `PROGRAM_ROOT`).
  uint256 internal constant PROGRAM_RATE = 23;

  /**
    Which opening the WHIR units and the terminal run: 0 the execution's own
    stack, 1 the program's.
  */
  uint256 internal constant OPENING = 24;

  /**
    1 for a session that opens the program's commitment alone, in a transcript
    of its own (`Init.opening`, session 2 of a posted batch): the bus's claim
    and the deferred one travel in the opening, values and all.
  */
  uint256 internal constant FRESH = 25;

  /// In such a session, the value the opening sent for the bus's claim.
  uint256 internal constant SENT_BUS = 26;

  /// In such a session, the value the opening sent for the deferred claim.
  uint256 internal constant SENT_DEFER = 27;

  /**
    1 for session 1 of a posted batch (`Judge`): a verification of a node's
    bytes, which end at its claims on the program's bytecode. After `glue` it
    is DONE, holding the bus's claim, and never reads a program opening:
    session 2 opens the program in a transcript of its own.
  */
  uint256 internal constant NODE = 28;

  /// The length of `State.head`.
  uint256 internal constant WORDS = 29;
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Vl
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  `State.vals`: the bus's four framework claims, every table column's evaluation
  in global order, the public input's two claims, then the Keccak reduction's
  claim on its committed outputs.

  @custom:date December 9th, 2026.
*/
library Vl {

  /// The bus's four framework claims, from here.
  uint256 internal constant FRAMEWORK = 0;

  /// Every table column's evaluation, in global order, from here.
  uint256 internal constant TABLES = 4;

  /**
    The public input's two claims, after the table columns (every global
    column but the five no table owns), from here.
  */
  uint256 internal constant PUBLIC = TABLES + Tables.N_COLUMNS - 5;

  /// The length of `State.vals`.
  uint256 internal constant WORDS = PUBLIC + 2;
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Lay
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The layout the announced sizes fix. Ported from `layout.rs` (`build_layout`)
  and `multilinear.rs` (`stack_offsets`); the static part is `Tables`.

  @custom:date December 9th, 2026.
*/
library Lay {

  /// The number of tables: XOR, MUL, SET, DEREF, JUMP and KECCAK.
  uint256 internal constant N_TABLES = 6;

  /// The global column of q_keccak.
  uint256 internal constant QKECCAK = 4;

  /// The Keccak table's index.
  uint256 internal constant OP_KECCAK = 5;

  /**
    The variables of q_keccak's slot index: `log2_ceil(25 * 24 / KECCAK_DEPTH)`.
  */
  uint256 internal constant SLOT_BITS = 6;

  /**
    The announced shape is one `build_layout` admits.

    @param _head The named scalars, the announced sizes set.
  */
  function check (
    uint256[] memory _head
  ) internal pure {
    unchecked {
      uint256 _logMemory = _head[Hd.LOG_MEMORY];
      bool _ok =
        _logMemory >= Tables.MIN_LOG_MEMORY
        && _logMemory <= Tables.MAX_LOG_MEMORY
        && _head[Hd.LOG_BYTECODE] <= Tables.MAX_LOG_BYTECODE;
      for (uint256 t = 0; t < N_TABLES; ++t) {
        _ok = _ok && _head[Hd.ROWS + t] <= (1 << Tables.MAX_TABLE_LOG);
      }
      if (!_ok) {
        revert AnnouncedTableSizes();
      }
    }
  }

  /**
    A table's height is the least power of two holding its rows, floored at its
    minimum.

    @param _head The named scalars, the row counts announced.

    @return _ Each table's log height.
  */
  function heights (
    uint256[] memory _head
  ) internal pure returns (uint256[6] memory) {
    uint256[6] memory _hOutput;
    unchecked {
      uint8[6] memory _floors = Tables.floors();
      for (uint256 t = 0; t < N_TABLES; ++t) {
        uint256 _log = P.log2Ceil(_head[Hd.ROWS + t]);
        _hOutput[t] = _log > _floors[t] ? _log : _floors[t];
      }
    }
    return _hOutput;
  }

  /**
    A column's log size, from the source `Tables.COLUMNS` names for it.

    @param _source The column's size source: 0 memory, 1 bytecode, 2 q_keccak,
      `3 + t` table `t`.
    @param _head The named scalars, the sizes announced.
    @param _h Each table's log height (`heights`).

    @return _ The column's log size.
  */
  function kappa (
    uint256 _source,
    uint256[] memory _head,
    uint256[6] memory _h
  ) private pure returns (uint256) {
    unchecked {
      if (_source == 0) {
        return _head[Hd.LOG_MEMORY];
      }
      if (_source == 1) {
        return _head[Hd.LOG_BYTECODE];
      }
      if (_source == 2) {
        return _h[OP_KECCAK] + SLOT_BITS;
      }
      return _h[_source - 3];
    }
  }

  /**
    Blocks of `2^size` laid end to end, largest first, ties by index: their
    offsets, written over `sizes`, and the total's `log2`, rounded up.

    @param _sizes Each block's log size; overwritten with its offset.

    @return _ The total's `log2`, rounded up.
  */
  function stackOffsets (
    uint256[] memory _sizes
  ) internal pure returns (uint256) {
    unchecked {
      uint256 n = _sizes.length;
      uint256 _present;
      for (uint256 k = 0; k < n; ++k) {
        _present |= 1 << _sizes[k];
      }
      uint256[] memory _offsets = new uint256[](n);
      uint256 _total;
      for (uint256 _size = 255; ; --_size) {
        if ((_present >> _size) & 1 == 1) {
          for (uint256 k = 0; k < n; ++k) {
            if (_sizes[k] == _size) {
              _offsets[k] = _total;
              _total += 1 << _size;
            }
          }
        }
        if (_size == 0) {
          break;
        }
      }
      for (uint256 k = 0; k < n; ++k) {
        _sizes[k] = _offsets[k];
      }
      return P.log2Ceil(_total);
    }
  }

  /**
    `log2` of the stacked bytecode's length: a word per instruction and tuple
    slot.

    @param _head The named scalars, the bytecode's log size set.

    @return _ `log2` of the stacked bytecode's length.
  */
  function programLog (
    uint256[] memory _head
  ) internal pure returns (uint256) {
    unchecked {
      return _head[Hd.LOG_BYTECODE] + Tables.BUS_BITS;
    }
  }

  /**
    The committed stack's log size and the level-0 lanes its commitment encodes.

    @param _head The named scalars, the sizes announced and `OPENING` set.

    @return _ The committed stack's log size.
    @return _ The level-0 lanes its commitment encodes.
  */
  function stackShape (
    uint256[] memory _head
  ) internal pure returns (uint256, uint256) {
    uint256 _stackLogOutput;
    uint256 _lanesOutput;
    unchecked {

      // The program's commitment is to the whole stacked bytecode, every lane.
      if (_head[Hd.OPENING] != 0) {
        return (programLog(_head), 1 << Tables.INITIAL_FOLDING_FACTOR);
      }
      uint256[6] memory h = heights(_head);
      bytes memory _columns = Tables.COLUMNS;
      uint256 _placed;
      for (uint256 c = 0; c < Tables.N_COLUMNS; ++c) {
        if (uint8(_columns[3 * c + 1]) == 0) {
          _placed += 1 << kappa(uint8(_columns[3 * c]), _head, h);
        }
      }
      _stackLogOutput = P.log2Ceil(_placed);
      if (_stackLogOutput < Tables.MIN_STACKED_LOG) {
        _stackLogOutput = Tables.MIN_STACKED_LOG;
      }
      if (_stackLogOutput > Tables.MAX_STACKED_LOG) {
        revert CommittedSize();
      }
      uint256 _lane = 1 << (_stackLogOutput - Tables.INITIAL_FOLDING_FACTOR);
      _lanesOutput = (_placed + _lane - 1) / _lane;
    }
    return (_stackLogOutput, _lanesOutput);
  }

  /**
    Where each column sits in the stack: its variables in the low byte and its
    offset above, or all ones for a column nothing commits.

    @param _head The named scalars, the sizes announced.

    @return _ Each global column's placement.
  */
  function placements (
    uint256[] memory _head
  ) internal pure returns (uint256[] memory) {
    uint256[] memory _outOutput;
    unchecked {
      uint256[6] memory h = heights(_head);
      bytes memory _columns = Tables.COLUMNS;
      uint256 n = Tables.N_COLUMNS;
      uint256 _blocks;
      for (uint256 c = 0; c < n; ++c) {
        if (uint8(_columns[3 * c + 1]) == 0) {
          ++_blocks;
        }
      }
      uint256[] memory _offsets = new uint256[](_blocks);
      uint256 _pos;
      for (uint256 c = 0; c < n; ++c) {
        if (uint8(_columns[3 * c + 1]) == 0) {
          _offsets[_pos++] = kappa(uint8(_columns[3 * c]), _head, h);
        }
      }
      stackOffsets(_offsets);
      _outOutput = new uint256[](n);
      _pos = 0;
      uint256 _qkeccak;
      for (uint256 c = 0; c < n; ++c) {
        uint256 _kind = uint8(_columns[3 * c + 1]);
        uint256 _variables = kappa(uint8(_columns[3 * c]), _head, h);
        if (_kind == 0) {
          _outOutput[c] = _variables | (_offsets[_pos++] << 8);

          // q_keccak precedes every column it carries.
          if (c == QKECCAK) {
            _qkeccak = _outOutput[c] >> 8;
          }
        } else if (_kind == 1) {
          _outOutput[c] = _variables | (
            (_qkeccak + (uint256(uint8(_columns[3 * c + 2])) << _variables)) <<
            8
          );
        } else {
          _outOutput[c] = type(uint256).max;
        }
      }
    }
    return _outOutput;
  }

  /**
    One bus side's blocks in the stacked leaf cube: each block's offset, the
    framework's first, and the cube's log size. `blob` is the side's blocks
    (`Tables.PUSH`, `PULL` or `COUNT`); `framework` says whether the state,
    memory and bytecode blocks lead it.

    @param _blob The side's blocks.
    @param _framework Whether the state, memory and bytecode blocks lead it.
    @param _head The named scalars, the sizes announced.

    @return _ Each block's offset, the framework's first.
    @return _ The cube's log size.
  */
  function busSide (
    bytes memory _blob,
    bool _framework,
    uint256[] memory _head
  ) internal pure returns (uint256[] memory, uint256) {
    uint256[] memory _offsetsOutput;
    uint256 _depthOutput;
    unchecked {
      uint256[6] memory h = heights(_head);
      uint256 _blocks = uint8(_blob[0]);
      uint256 _lead = _framework ? 3 : 0;
      _offsetsOutput = new uint256[](_lead + _blocks);
      if (_framework) {
        (_offsetsOutput[0], _offsetsOutput[1], _offsetsOutput[2]) = (0,
        _head[Hd.LOG_MEMORY], _head[Hd.LOG_BYTECODE]);
      }
      uint256 _pos = 1;
      for (uint256 b = 0; b < _blocks; ++b) {
        _offsetsOutput[_lead + b] = h[uint8(_blob[_pos])];
        uint256 _coordinates = uint8(_blob[_pos + 1]);
        _pos += 2;
        for (uint256 c = 0; c < _coordinates; ++c) {
          _pos += 1 + 5 * uint256(uint8(_blob[_pos]));
        }
      }
      _depthOutput = stackOffsets(_offsetsOutput);
    }
    return (_offsetsOutput, _depthOutput);
  }

  /**
    One block's fingerprint on a row of its table's columns: `beta` plus its
    coordinates weighted by the slots' weights `weights[0..]`. Reads the block
    at `at` in `blob` and returns where the next one starts.

    @param _blob The side's blocks.
    @param _pos Where the block starts in `blob`.
    @param _row The row of the block's table's columns.
    @param _weights The slots' weights.
    @param _beta The fingerprint's constant term.

    @return _ The block's fingerprint on the row.
    @return _ Where the next block starts.
  */
  function blockValue (
    bytes memory _blob,
    uint256 _pos,
    uint256[] memory _row,
    uint256[] memory _weights,
    uint256 _beta
  ) internal pure returns (uint256, uint256) {
    uint256 _valueOutput;
    uint256 _nextOutput;
    unchecked {
      uint256 _coordinates = uint8(_blob[_pos + 1]);
      _pos += 2;
      _valueOutput = _beta;
      for (uint256 _slot = 0; _slot < _coordinates; ++_slot) {
        uint256 _terms = uint8(_blob[_pos++]);
        uint256 _coordinate;
        for (uint256 k = 0; k < _terms; ++k) {
          uint256 _variables = uint8(_blob[_pos]);
          uint256 _term =
            (uint256(uint8(_blob[_pos + 3])) << 8) | uint8(_blob[_pos + 4]);
          if (_variables >= 1) {
            uint256 _column = _row[uint8(_blob[_pos + 1])];
            _term = _term == 1 ? _column : F.mulK(_column, _term);
            if (_variables == 2) {
              _term = F.mul(_term, _row[uint8(_blob[_pos + 2])]);
            }
          }
          _coordinate ^= _term;
          _pos += 5;
        }
        _valueOutput ^= F.mul(_weights[_slot], _coordinate);
      }
      _nextOutput = _pos;
    }
    return (_valueOutput, _nextOutput);
  }

  /**
    The column claim `k` of `State.vals` is on (`Vl`).

    @param _k The claim's index in `State.vals`.

    @return _ The global column the claim is on.
  */
  function claimColumn (
    uint256 _k
  ) internal pure returns (uint256) {
    unchecked {
      if (_k < Vl.TABLES) {
        return _k;
      }
      if (_k < Vl.PUBLIC) {
        return _k + 1;
      }
      return _k - Vl.PUBLIC;
    }
  }

  /**
    Whether anything commits `column`: a claim on one that nothing commits never
    reaches the stack.

    @param _columns `Tables.COLUMNS`.
    @param _column The global column.

    @return _ Whether anything commits `column`.
  */
  function committed (
    bytes memory _columns,
    uint256 _column
  ) internal pure returns (bool) {
    return uint8(_columns[3 * _column + 1]) != 2;
  }

  /**
    WHIR's opening shape at this size and rate (`whir.rs`, `derive_config`): per
    level its fold count in the low byte, its log inverse rate in the next and
    its query count above.

    @param _stackLog The committed stack's log size.
    @param _logInvRate The log inverse rate.

    @return _ Each level's fold count, log inverse rate and query count, packed.
  */
  function whirConfig (
    uint256 _stackLog,
    uint256 _logInvRate
  ) internal pure returns (uint256[] memory) {
    uint256[] memory _levelsOutput;
    unchecked {
      if (
        _logInvRate < Tables.MIN_LOG_INV_RATE
        || _logInvRate > Tables.MAX_LOG_INV_RATE
        || _stackLog < Tables.MIN_STACKED_LOG
        || _stackLog > Tables.MAX_STACKED_LOG
      ) {
        revert WhirShape();
      }
      uint256 _sizes = Tables.MAX_STACKED_LOG - Tables.MIN_STACKED_LOG + 1;
      uint256 _entry =
        6 * (
          (_logInvRate - Tables.MIN_LOG_INV_RATE) * _sizes + _stackLog -
          Tables.MIN_STACKED_LOG
        );
      bytes memory _queries = Tables.WHIR_QUERIES;
      uint256 _count;
      while (_count < 6 && uint8(_queries[_entry + _count]) != 0) ++_count;
      _levelsOutput = new uint256[](_count);
      uint256 _fold = Tables.INITIAL_FOLDING_FACTOR;
      uint256 _rate = _logInvRate;
      uint256 _remaining = _stackLog - _fold;
      uint256 _level;
      while (true) {
        if (_level == _count) {
          revert QueryCountLadder();
        }
        _levelsOutput[_level] = _fold | (_rate << 8) | (
          uint256(uint8(_queries[_entry + _level])) << 16
        );
        ++_level;
        if (_remaining <= Tables.RESIDUAL_MAX_LOG) {
          break;
        }
        _rate += _fold - (
          _level == 1 ? Tables.RS_DOMAIN_INITIAL_REDUCTION_FACTOR :
          Tables.RS_DOMAIN_SUBSEQUENT_REDUCTION_FACTOR
        );
        _fold = _remaining < Tables.SUBSEQUENT_FOLDING_FACTOR ? _remaining :
        Tables.SUBSEQUENT_FOLDING_FACTOR;
        _remaining -= _fold;
      }
      if (_level != _count) {
        revert QueryCountLadder();
      }
    }
    return _levelsOutput;
  }

  /**
    Where the block after the one at `pos` starts.

    @param _blob The side's blocks.
    @param _pos Where the block starts in `blob`.

    @return _ Where the next block starts.
  */
  function blockSkip (
    bytes memory _blob,
    uint256 _pos
  ) internal pure returns (uint256) {
    unchecked {
      uint256 _coordinates = uint8(_blob[_pos + 1]);
      _pos += 2;
      for (uint256 c = 0; c < _coordinates; ++c) {
        _pos += 1 + 5 * uint256(uint8(_blob[_pos]));
      }
      return _pos;
    }
  }

  /**
    The owner of the block at `at`.

    @param _blob The side's blocks.
    @param _pos Where the block starts in `blob`.

    @return _ The block's owner.
  */
  function blockOwner (
    bytes memory _blob,
    uint256 _pos
  ) internal pure returns (uint256) {
    return uint8(_blob[_pos]);
  }
}


// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../generated/Tables.sol";
import { BytecodeValue, WhirTerminal, WrongStage, ProgramRoot, ProgramClaim }
 from "./Errors.sol";
import { F } from "./F.sol";
import { P } from "./P.sol";
import { State, Ph, Hd, Vl, Lay } from "./S.sol";
import { Stage } from "./Stage.sol";
import { T } from "./T.sol";

/**
  The bytecode sent with the last unit is not the program the verification was
  opened for.
*/
error WrongBytecode ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title StageEnd
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  WHIR's terminal (`whir.rs`, the end of `verify_whir`) and stage 8 of `walk`.
  The final sumcheck leaves one point; every claim glued into the running claim
  is rebound there: the stacked opening's batch (the ring-switched claim, the
  column claims, the commitment's out-of-domain claim), then each level's
  out-of-domain claim and queries. Last, the bus's bytecode claim: a pass over
  the program's bytecode.

  From its first unit on, `State.alphas` is the terminal point, the fold
  challenges then the sumcheck's; `Hd.A` is the weight so far; `Hd.B` is the
  final polynomial at the sumcheck's point.

  @custom:date December 9th, 2026.
*/
contract StageEnd is
  Stage {

  /// Queries of one level's induced weight a unit takes.
  uint256 internal constant GLUE_QUERIES = 32;

  /// The challenges the ring switch's map is drawn from (`ring_switch.rs`).
  uint256 internal constant MAP_CHALLENGES = 16;

  /**
    One unit: the one its phase names, `T_SUMCHECK` to `PROGRAM_BATCH`. Reverts
    on any other phase.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
    @param _aux The program's stacked bytecode, read by the `BYTECODE` unit
      only.
  */
  function step (
    State memory _s,
    T.Tr memory _t,
    bytes calldata _aux
  ) internal pure override {
    uint256 _phase = _s.phase;
    if (_phase == Ph.T_SUMCHECK) {
      sumcheck(_s, _t);
    } else if (_phase == Ph.T_RING) {
      ring(_s);
    } else if (_phase == Ph.T_CLAIMS) {
      claims(_s);
    } else if (_phase == Ph.T_GLUE) {
      glue(_s);
    } else if (_phase == Ph.BYTECODE) {
      bytecode(_s, _aux);
    } else if (_phase == Ph.PROGRAM) {
      program(_s, _t);
    } else if (_phase == Ph.PROGRAM_BATCH) {
      programBatch(_s, _t);
    } else {
      revert WrongStage(_phase);
    }
  }

  /**
    The final level closes with a sumcheck over the low part of the folded lane,
    sent in clear.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function sumcheck (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _folds = _s.alphas.length;
      uint256 _mu = _s.oodz.length - _folds;
      (uint256[] memory _tail, uint256 _claim) = T.sumcheck(
        _t, _s.head[Hd.CLAIM], 3, _mu
      );
      uint256[] memory _point = new uint256[](_folds + _mu);
      for (uint256 k = 0; k < _folds; ++k) {
        _point[k] = _s.alphas[k];
      }
      for (uint256 k = 0; k < _mu; ++k) {
        _point[_folds + k] = _tail[k];
      }
      uint256[] memory _low = new uint256[](1 << _mu);
      for (uint256 k = 0; k < _low.length; ++k) {
        _low[k] = _s.x[k];
      }
      _s.alphas = _point;
      _s.head[Hd.CLAIM] = _claim;
      _s.head[Hd.A] = 0;
      _s.head[Hd.B] = P.mlEval(_low, _tail, 0, _mu);
      _s.x = new uint256[](0);

      // Nothing is ring-switched on the program's commitment.
      _s.phase = _s.head[Hd.OPENING] == 0 ? Ph.T_RING : Ph.T_CLAIMS;
    }
  }

  /**
    The point the stacked opening's weights read: the terminal point rotated
    left by level 0's folds, which index the lanes, the stack's high
    coordinates.

    @param _s The state, its terminal point in `State.alphas`.

    @return _ The rotated point.
  */
  function rotated (
    State memory _s
  ) private pure returns (uint256[] memory) {
    uint256[] memory _xOutput;
    unchecked {
      uint256 n = _s.alphas.length;
      uint256 _lanes = Tables.INITIAL_FOLDING_FACTOR;
      _xOutput = new uint256[](n);
      for (uint256 k = 0; k < n; ++k) {
        _xOutput[k] = _s.alphas[(k + _lanes) % n];
      }
    }
    return _xOutput;
  }

  /**
    The ring-switched claim's weight, which leads the batch: q_keccak's selector
    times `W = Phi(eq(r, .))`, `sum_k c_k prod_n (1 + r_n^(2^k) + r'_n)`.

    @param _s The state, advanced in place.
  */
  function ring (
    State memory _s
  ) private pure {
    unchecked {
      uint256[] memory x = rotated(_s);
      uint256 _placement = Lay.placements(_s.head)[Lay.QKECCAK];
      uint256 _variables = _placement & 0xff;
      uint256[] memory _frobenius = new uint256[](_variables);
      for (uint256 n = 0; n < _variables; ++n) {
        _frobenius[n] = _s.ring[n];
      }
      uint256 _total;
      for (uint256 k = 0; k < 64; ++k) {
        uint256 _product = _s.ring[_variables + k];
        for (uint256 n = 0; n < _variables; ++n) {
          uint256 _value = _frobenius[n];
          _product = F.mul(_product, 1 ^ _value ^ x[n]);
          _frobenius[n] = F.sq(_value);
        }
        _total ^= _product;
      }
      _s.head[Hd.A] ^= F.mul(
        P.eqAbove(x, x.length, _variables, _placement >> 8), _total
      );
      _s.ring = new uint256[](0);
      _s.phase = Ph.T_CLAIMS;
    }
  }

  /**
    The column claims' weights and the commitment's out-of-domain one, each
    scaled by its power of the batching challenge. A claim's weight is eq at its
    point over its column's variables, times the selector of its column's block.
    Claims share few points: the bus point's two prefixes, each table's prefix
    of the table sumcheck's point, and the public input's line.

    @param _s The state, advanced in place.
  */
  function claims (
    State memory _s
  ) private pure {
    unchecked {
      if (_s.head[Hd.OPENING] != 0) {
        return programClaims(_s);
      }
      uint256[] memory x = rotated(_s);
      uint256[] memory _placements = Lay.placements(_s.head);
      bytes memory _columns = Tables.COLUMNS;
      uint256[6] memory h = Lay.heights(_s.head);
      uint256 _logMemory = _s.head[Hd.LOG_MEMORY];

      /*
        eq at each shared point: 0 memory, 1 bytecode, 2..8 the tables, 8 the
        public line.
      */
      uint256[9] memory _eq;
      _eq[0] = P.eqEval(_s.zeta, 0, x, 0, _logMemory);
      _eq[1] = P.eqEval(_s.zeta, 0, x, 0, _s.head[Hd.LOG_BYTECODE]);
      for (uint256 _table = 0; _table < Lay.N_TABLES; ++_table) {
        _eq[2 + _table] = P.eqEval(_s.tpoint, 0, x, 0, h[_table]);
      }
      {

        // The public point is the challenge, then zeros.
        uint256 _line = 1 ^ _s.head[Hd.PUBLIC_CHALLENGE] ^ x[0];
        for (uint256 n = 1; n < _logMemory; ++n) {
          _line = F.mul(_line, 1 ^ x[n]);
        }
        _eq[8] = _line;
      }
      uint8[6] memory _bases = Tables.bases();
      uint256 _gamma = _s.head[Hd.GAMMA];
      uint256 _scale = _gamma;
      uint256 _total;
      for (uint256 k = 0; k < Vl.WORDS; ++k) {
        uint256 _column = Lay.claimColumn(k);
        if (!Lay.committed(_columns, _column)) {
          continue;
        }
        uint256 _group;
        if (k < Vl.TABLES) {
          _group = k < 3 ? 0 : 1;
        } else if (k < Vl.PUBLIC) {
          _group = 2 + Lay.N_TABLES - 1;
          while (_bases[_group - 2] > _column) --_group;
        } else {
          _group = 8;
        }
        uint256 _placement = _placements[_column];
        uint256 _weight =
          F.mul(
            _eq[_group],
            P.eqAbove(x, x.length, _placement & 0xff, _placement >> 8)
          );
        _total ^= F.mul(_scale, _weight);
        _scale = F.mul(_scale, _gamma);
      }
      _total ^= F.mul(_scale, P.eqEval(_s.oodz, 0, x, 0, x.length));
      _s.head[Hd.A] ^= _total;
      _s.head[Hd.C] = 0;
      _s.i = 0;
      _s.j = 0;
      _s.phase = Ph.T_GLUE;
    }
  }

  /**
    Each level's glued claims at the terminal point's coordinates from that
    level's folds on: its out-of-domain claim, scaled by lambda, and its batched
    queries, by lambda squared. A query contributes the novel-basis column
    weight `prod_k (1 + p_k (1 + What_k(x_q)))`, scaled by its power of lambda.
    Then the terminal check: the weight times the final polynomial is the claim
    the sumcheck left.

    @param _s The state, advanced in place.
  */
  function glue (
    State memory _s
  ) private pure {
    unchecked {
      uint256[] memory _record = _s.glue;
      uint256 _pos = _s.i;
      if (_pos < _record.length) {
        (uint256 _lambda, uint256 _mu, uint256 _queries) = (_record[_pos],
        _record[_pos + 1], _record[_pos + 2]);
        uint256 _start = _s.alphas.length - _mu;
        uint256 _index = _s.j;
        if (_index == 0) {
          _s.head[Hd.A] ^= F.mul(
            _lambda, P.eqEval(_record, _pos + 3, _s.alphas, _start, _mu)
          );
        }
        uint256 _end =
          _index + GLUE_QUERIES < _queries ? _index + GLUE_QUERIES : _queries;
        uint256 _total = _s.head[Hd.C];
        for (; _index < _end; ++_index) {
          uint256 _at_ = _pos + 3 + _mu + 2 * _index;
          _total ^= induced(
            _record[_at_], _record[_at_ + 1], _s.alphas, _start, _mu
          );
        }
        if (_index < _queries) {
          _s.head[Hd.C] = _total;
          _s.j = _index;
          return;
        }
        _s.head[Hd.A] ^= F.mul(F.mul(_lambda, _lambda), _total);
        _s.head[Hd.C] = 0;
        _s.j = 0;
        _s.i = _pos + 3 + _mu + 2 * _queries;
        if (_s.i < _record.length) {
          return;
        }
      }
      if (F.mul(_s.head[Hd.A], _s.head[Hd.B]) != _s.head[Hd.CLAIM]) {
        revert WhirTerminal();
      }
      _s.glue = new uint256[](0);
      _s.alphas = new uint256[](0);
      _s.i = 0;
      if (_s.head[Hd.OPENING] != 0) {

        // The program's opening closed: both claims on the bytecode hold.
        _s.oodz = new uint256[](0);
        _s.defer = new uint256[](0);
        _s.phase = Ph.DONE;
      } else if (_s.head[Hd.NODE] == 1) {

        // A node's bytes end at its claims: session 2 opens the program.
        _s.phase = Ph.DONE;
      } else {
        _s.phase = _s.head[Hd.PROGRAM_ROOT] == 0 ? Ph.BYTECODE : Ph.PROGRAM;
      }
    }
  }

  /**
    8] For a program known by its commitment (`lib.rs`,
    `verify_execution_committed`): one more stacked opening, of a stack that is
    the whole stacked bytecode, in two units. This one reads the caller's claim
    off the proof and holds it to the one the verification was opened for; then
    the root, read as every commitment's is, which must be the one the
    verification was opened for; then the out-of-domain point.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function program (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _vars = Lay.programLog(_s.head);

      /*
        The caller's claim travels in the proof, ahead of the commitment: it
        stands in the transcript before the challenge that batches it.
      */
      if (_s.defer.length != _vars + 1) {
        revert ProgramClaim();
      }
      if (_s.head[Hd.FRESH] == 1) {
        fresh(_s, _t, _vars);
      } else {
        uint256[] memory _sent = T.scalars(_t, _vars + 1);
        for (uint256 k = 0; k <= _vars; ++k) {
          if (_sent[k] != _s.defer[k]) {
            revert ProgramClaim();
          }
        }
      }
      if (T.digest(_t) != bytes32(_s.head[Hd.PROGRAM_ROOT])) {
        revert ProgramRoot();
      }
      T.grind(_t, Tables.OOD_GRINDING_BITS);
      _s.oodz = T.samples(_t, _vars);
      _s.phase = Ph.PROGRAM_BATCH;
    }
  }

  /**
    Session 2's claims (`Init.opening`): the transcript is the opening's own,
    seeded as a verification's is with the program's IV and the node's public
    input. The bus's claim travels first, then the deferred one, each its point
    then its value; the points must be the session's. The values sent take the
    place of the bus's derived value and the deferred claim's, so the batch and
    the opening run as a root's do; the session's opener compares them, at
    the end, with the ones the node claimed.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
    @param _vars The program stack's variables.
  */
  function fresh (
    State memory _s,
    T.Tr memory _t,
    uint256 _vars
  ) private pure {
    unchecked {
      T.init(_t, bytes32(_s.head[Hd.IV]), bytes32(_s.head[Hd.PUBLIC_INPUT]));
      uint256 _lb = _s.head[Hd.LOG_BYTECODE];
      uint256[] memory _bus = T.scalars(_t, _vars + 1);
      for (uint256 k = 0; k < _vars; ++k) {
        if (_bus[k] != (k < _lb ? _s.zeta[k] : _s.bslot[k - _lb])) {
          revert ProgramClaim();
        }
      }
      uint256[] memory _deferred = T.scalars(_t, _vars + 1);
      for (uint256 k = 0; k < _vars; ++k) {
        if (_deferred[k] != _s.defer[k]) {
          revert ProgramClaim();
        }
      }
      _s.head[Hd.SENT_BUS] = _bus[_vars];
      _s.head[Hd.BYTECODE_VALUE] = _bus[_vars];
      _s.head[Hd.SENT_DEFER] = _deferred[_vars];
      _s.defer[_vars] = _deferred[_vars];
    }
  }

  /**
    The rest: the out-of-domain value, the opening's one grind, the ring
    switch's map challenges, which weigh nothing here, and the batching
    challenge. The batch is the bus's claim, the caller's, then the
    out-of-domain one.

    @param _s The state, advanced in place.
    @param _t The transcript, over the chunk's slices.
  */
  function programBatch (
    State memory _s,
    T.Tr memory _t
  ) private pure {
    unchecked {
      uint256 _vars = Lay.programLog(_s.head);
      uint256 _oodValue = T.scalar(_t);
      T.grind(_t, Tables.BATCH_GRINDING_BITS);
      T.samples(_t, MAP_CHALLENGES);

      // The bus's point is zeta's low coordinates then the slot point.
      uint256 _gamma = T.sample(_t);
      uint256 _target =
        _s.head[Hd.BYTECODE_VALUE] ^ F.mul(
          _gamma, _s.defer[_vars] ^ F.mul(_gamma, _oodValue)
        );
      _s.head[Hd.OPENING] = 1;
      _s.head[Hd.LOG_INV_RATE] = _s.head[Hd.PROGRAM_RATE];

      // The opening's shape, checked here as `verify_whir` checks it first.
      Lay.whirConfig(_vars, _s.head[Hd.LOG_INV_RATE]);
      _s.head[Hd.ROOT] = _s.head[Hd.PROGRAM_ROOT];
      _s.head[Hd.GAMMA] = _gamma;
      _s.head[Hd.CLAIM] = _target;
      _s.tpoint = new uint256[](0);
      _s.i = 0;
      _s.phase = Ph.W_FOLD;
    }
  }

  /**
    The program opening's weights: eq at the bus's point, at the caller's and at
    the out-of-domain point, each over the whole stack, scaled by its power of
    the batching challenge.

    @param _s The state, advanced in place.
  */
  function programClaims (
    State memory _s
  ) private pure {
    unchecked {
      uint256[] memory x = rotated(_s);
      uint256 _vars = x.length;
      uint256 _logBytecode = _s.head[Hd.LOG_BYTECODE];
      uint256 _gamma = _s.head[Hd.GAMMA];
      uint256 _own =
        F.mul(
          P.eqEval(_s.zeta, 0, x, 0, _logBytecode),
          P.eqEval(_s.bslot, 0, x, _logBytecode, Tables.BUS_BITS)
        );
      uint256 _total =
        _own ^ F.mul(
          _gamma,
          P.eqEval(_s.defer, 0, x, 0, _vars) ^ F.mul(
            _gamma, P.eqEval(_s.oodz, 0, x, 0, _vars)
          )
        );
      _s.head[Hd.A] ^= _total;
      _s.head[Hd.C] = 0;
      _s.zeta = new uint256[](0);
      _s.bslot = new uint256[](0);
      _s.i = 0;
      _s.j = 0;
      _s.phase = Ph.T_GLUE;
    }
  }

  /**
    One query's novel-basis column weight at the terminal point, `prod_k (1 +
    p_k (1 + What_k(x_q)))`, scaled.

    @param _position The query's position in the level's domain.
    @param _weight The sum of the powers of lambda of the level's queries at
      that position.
    @param _point The terminal point.
    @param _start The first coordinate of `point` the level reads: its folds on.
    @param _mu The level's message variables, the coordinates read.

    @return _ The weight times the column weight.
  */
  function induced (
    uint256 _position,
    uint256 _weight,
    uint256[] memory _point,
    uint256 _start,
    uint256 _mu
  ) private pure returns (uint256) {
    uint256 _productOutput;
    unchecked {
      bytes memory _roots = Tables.SUBSPACE_ROOTS;
      bytes memory _inverses = Tables.SUBSPACE_INVERSES;
      _productOutput = _weight;
      uint256 _basis = _position;
      for (uint256 k = 0; k < _mu; ++k) {
        uint256 _what = F.kmul(_basis, F.item(_inverses, k, 8));
        _basis = F.ksq(_basis) ^ F.kmul(F.item(_roots, k, 8), _basis);
        _productOutput = F.mul(
          _productOutput, 1 ^ F.mulK(_point[_start + k], 1 ^ _what)
        );
      }
    }
    return _productOutput;
  }

  /**
    8] The bus's bytecode claim: the stacked bytecode multilinear at zeta's low
    coordinates, then the slot point. `aux` is the stacked bytecode, its words
    little-endian, which must hash to the program's IV.

    @param _s The state, advanced in place.
    @param _aux The program's stacked bytecode, its words little-endian.
  */
  function bytecode (
    State memory _s,
    bytes calldata _aux
  ) private pure {
    unchecked {
      uint256 _logBytecode = _s.head[Hd.LOG_BYTECODE];
      uint256 _instructions = 1 << _logBytecode;
      if (_aux.length != (8 * _instructions) << Tables.BUS_BITS) {
        revert WrongBytecode();
      }
      if (
        keccak256(abi.encodePacked(Tables.TAG, _aux)) !=
        bytes32(_s.head[Hd.IV])
      ) {
        revert WrongBytecode();
      }

      /*
        The low coordinates' eq table weighs an instruction, the slot point's a
        tuple slot.
      */
      uint256[] memory _low = P.eqKernel(_s.zeta, 0, _logBytecode);
      uint256[] memory _slots = P.eqKernel(_s.bslot, 0, Tables.BUS_BITS);
      uint256 _value;
      for (uint256 _slot = 0; _slot < (1 << Tables.BUS_BITS); ++_slot) {
        uint256 _share;
        for (uint256 _pc = 0; _pc < _instructions; ++_pc) {
          uint256 _word;
          uint256 _from = 8 * (_slot * _instructions + _pc);
          assembly ("memory-safe") {
            _word := shr(192, calldataload(add(_aux.offset, _from)))
          }
          if (_word != 0) {
            _share ^= F.mulK(_low[_pc], F.swap64(_word));
          }
        }
        _value ^= F.mul(_slots[_slot], _share);
      }
      if (_value != _s.head[Hd.BYTECODE_VALUE]) {
        revert BytecodeValue();
      }
      _s.zeta = new uint256[](0);
      _s.bslot = new uint256[](0);
      _s.tpoint = new uint256[](0);
      _s.oodz = new uint256[](0);
      _s.phase = Ph.DONE;
    }
  }
}


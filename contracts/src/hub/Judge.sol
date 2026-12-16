// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Codec } from "../machine/Codec.sol";
import "../verifier/Errors.sol";
import { State, Ph, Hd, Lay } from "../verifier/S.sol";
import { IStage, Init } from "../verifier/Stage.sol";
import { ChunksMismatch, Verifier } from "../verifier/Verifier.sol";
import { Uploads } from "./Uploads.sol";

/// What the judge needs of the hub that made it.
interface IHubForJudge {
  function iv () external view returns (bytes32);
  function logBytecode () external view returns (uint256);
  function programRoot () external view returns (bytes32);
  function programRate () external view returns (uint256);
  function verifier () external view returns (Verifier);
  function uploads () external view returns (Uploads);
  function batchOf (bytes32 _upload) external view returns (bytes32);
  function verdicts (bytes32 _batch) external view returns (uint8);
  function record (bytes32 _batch, uint8 _verdict) external;
}

/// A session over a batch that was not opened, or is not where the call says.
error NoSession ();

/// A session was opened before.
error SessionOpen ();

/// The batch's record does not match what the call names.
error NotTheBatch ();

/// Block hashes that do not chain to the upload's fingerprint, or a window of other bytes.
error WindowNotUploaded ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Judge
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The L1 verdict on a posted batch (`docs/posted-batches.md`, "Verdicts"), for
  a batch no landing accepts. Made by the hub, which alone records what it
  finds.

  Session 1 runs the verifier over the batch's uploaded bytes to its deferred
  claim, the statement pinned from the hub's record: the hub's program, the
  aggregate word the hub computed, the header the poster logged. Anyone
  advances it, any units at a time, over windows of the upload, every byte
  authenticated against the upload's fingerprint before any unit runs. A
  window is cut to the bytes between the cursors, so a read past them is the
  proof's own exhaustion, as the native verifier's, and a crossing of the
  cursors is too; an exhaustion while the windows do not reach the other
  cursor is the caller's (`SliceShort`). A stage's content error, by an
  allowlisted selector, records REJECTED; any other failure reverts, to be
  retried. Session 1 ends at DONE (`Hd.NODE`), where the node's claims are
  reached and no unit reads further; if the cursors do not meet there,
  REJECTED.

  Session 2 then opens the hub's program commitment at the bus's point and the
  deferred claim's, in a transcript of its own (`Init.opening`), over an
  opening anyone makes from the public bytecode and pins when opening the
  session; any number run at once. Every failure reverts. At the end, values
  equal to those the node claimed record ACCEPTED; other values, which a
  verified opening proves false, record REJECTED.

  @custom:date December 14th, 2026.
*/
contract Judge {

  /// The verdicts the hub records (`Hub.ACCEPTED`, `Hub.REJECTED`).
  uint8 private constant ACCEPTED = 1;
  uint8 private constant REJECTED = 2;

  /// Session 1 has reached the deferred claim.
  bytes32 private constant CLAIMED = bytes32(uint256(1));

  /// The hub that made this judge.
  IHubForJudge public immutable hub;

  /**
    Each batch's session 1: `H(H(state), fpos, bpos)` while it runs, `CLAIMED`
    once it reached the deferred claim.
  */
  mapping (
    bytes32 _batch => bytes32 _seal
  ) public sessions;

  /// Each batch's upload, as session 1 was opened over it.
  mapping (
    bytes32 _batch => bytes32 _upload
  ) public uploadOf;

  /// The hash of each batch's header, as session 1 was opened with it.
  mapping (
    bytes32 _batch => bytes32 _header
  ) public headerOf;

  /// The hash of the state session 1 ended in, at the node's claims.
  mapping (
    bytes32 _batch => bytes32 _state
  ) public claimedAt;

  /**
    Each session 2, by `openingId`: `H(H(state), link)` while it runs.
  */
  mapping (
    bytes32 _id => bytes32 _seal
  ) public openings;

  /**
    Session 1 of `batch` moved: the cursors now stand at `fpos` and `bpos`.

    @param batch The batch.
    @param fpos The front cursor.
    @param bpos The back cursor.
  */
  event Advanced (
    bytes32 indexed batch,
    uint256 fpos,
    uint256 bpos
  );

  /**
    Session 1 of `batch` reached the deferred claim.

    @param batch The batch.
  */
  event Claimed (
    bytes32 indexed batch
  );

  /**
    A stage's content error over the batch's bytes, or a session 2 that proved
    a claim false: the hub records REJECTED.

    @param batch The batch.
    @param selector The error, or zero for a false claim.
  */
  event Rejected (
    bytes32 indexed batch,
    bytes4 selector
  );

  constructor () {
    hub = IHubForJudge(msg.sender);
  }

  /**
    The claim words of a header: each 24 bytes, read little-endian, one
    scalar (`c0`, `c1`, then `c2`). The zeros that fill the last 16-byte cell
    are no word.

    @param _header The header's cells.

    @return _claim The claim.
  */
  function claimOf (
    bytes calldata _header
  ) public pure returns (uint256[] memory _claim) {
    _claim = new uint256[](_header.length / 24);
    for (uint256 k = 0; k < _claim.length; ++k) {
      uint256 _x;
      for (uint256 b = 0; b < 24; ++b) {
        _x |= uint256(uint8(_header[24 * k + b])) << (8 * b);
      }
      _claim[k] = _x;
    }
  }

  /**
    The state session 1 of a batch starts from: the hub's committed program,
    the aggregate's public input over its word and its deferred claim.

    @param _header The header's cells.
    @param _word The aggregate word the hub computed.

    @return _ The encoded state.
  */
  function initialState (
    bytes calldata _header,
    bytes32 _word
  ) public view returns (bytes memory) {
    uint256[] memory _claim = claimOf(_header);
    bytes32 _iv = hub.iv();
    State memory s = abi.decode(
      Init.committed(
        _iv, hub.logBytecode(), hub.programRoot(), hub.programRate(),
        Codec.publicInput(_iv, _word, _claim), _claim
      ),
      (State)
    );
    // The node's bytes end at its claims (`Hd.NODE`): no unit reads past them.
    s.head[Hd.NODE] = 1;
    return abi.encode(s);
  }

  /**
    Open session 1 of `batch`: the statement is pinned from what the hub
    recorded of it. Anyone opens it, once.

    @param _batch The batch; reverts with `NotTheBatch` unless the hub posted
      it over `upload` with this header, word and entries hash.
    @param _upload The upload it was posted over.
    @param _header The header's cells, as `Messages` logged them.
    @param _word The aggregate word, as `Messages` logged it.
    @param _entries The entries hash, as `Messages` logged it.
  */
  function open (
    bytes32 _batch,
    bytes32 _upload,
    bytes calldata _header,
    bytes32 _word,
    bytes32 _entries
  ) external {
    if (sessions[_batch] != 0) {
      revert SessionOpen();
    }
    (bytes32 _fingerprint, uint256 _length) = hub.uploads().closed(_upload);
    if (
      hub.batchOf(_upload) != _batch ||
      keccak256(abi.encodePacked(_upload, _fingerprint, keccak256(_header), _word, _entries)) != _batch
    ) {
      revert NotTheBatch();
    }
    uploadOf[_batch] = _upload;
    headerOf[_batch] = keccak256(_header);
    sessions[_batch] = keccak256(abi.encode(keccak256(initialState(_header, _word)), uint256(0), _length));
    emit Advanced(_batch, 0, _length);
  }

  /**
    Whether `selector` is a stage's content error: one only the proof's own
    bytes raise (`docs/spikes/S1-solidity-verdicts.md`, section 1).

    @param _selector The error's selector.

    @return _ Whether it is.
  */
  function content (
    bytes4 _selector
  ) public pure returns (bool) {
    return _selector == AnnouncedHighLimb.selector || _selector == PcsInverseRate.selector ||
      _selector == AnnouncedTableSizes.selector || _selector == GkrLayer.selector ||
      _selector == BusCountZero.selector || _selector == BytecodeShare.selector ||
      _selector == CommittedSize.selector || _selector == WhirShape.selector ||
      _selector == QueryCountLadder.selector || _selector == TableSumcheckTerminal.selector ||
      _selector == KeccakProduct.selector || _selector == KeccakLayer.selector ||
      _selector == KeccakOpening.selector || _selector == StackedClaims.selector ||
      _selector == MerkleRootMismatch.selector || _selector == WhirFinalQuery.selector ||
      _selector == WhirTerminal.selector || _selector == GrindingNonce.selector;
  }

  /// The slices a unit reads: each window cut to the bytes between the cursors.
  struct Cut {
    uint256 fpos;
    uint256 bpos;
    uint256 fa;
    uint256 ba;
  }

  /**
    Advance session 1 of `batch` by `units` units from `state`, the cursors at
    `fpos` and `bpos`, over `front` (whole blocks from block `fa`, holding
    `fpos`) and `back` (whole blocks from block `ba`, holding `bpos`), with
    `hashes` every block's hash of the upload.

    @param _batch The batch; reverts with `NoSession` unless its session stands
      at `state`, `fpos` and `bpos`.
    @param _state The encoded state.
    @param _cut The cursors and the windows' first blocks.
    @param _hashes Every block's hash; reverts with `WindowNotUploaded` unless
      they are the upload's and the windows their blocks.
    @param _front The front window.
    @param _back The back window.
    @param _units How many units to run.
  */
  function advance (
    bytes32 _batch,
    bytes calldata _state,
    Cut calldata _cut,
    bytes32[] calldata _hashes,
    bytes calldata _front,
    bytes calldata _back,
    uint256 _units
  ) external {
    if (sessions[_batch] != keccak256(abi.encode(keccak256(_state), _cut.fpos, _cut.bpos))) {
      revert NoSession();
    }
    if (hub.verdicts(_batch) != 0) {
      revert SessionOpen();
    }
    uint256 _block = hub.uploads().BLOCK();
    {
      (bytes32 _fingerprint, uint256 _length) = hub.uploads().closed(uploadOf[_batch]);
      if (_hashes.length != (_length + _block - 1) / _block) {
        revert WindowNotUploaded();
      }
      bytes32 _chain;
      for (uint256 k = 0; k < _hashes.length; ++k) {
        _chain = keccak256(abi.encode(_chain, _hashes[k]));
      }
      if (hub.uploads().fingerprint(_chain, _length) != _fingerprint) {
        revert WindowNotUploaded();
      }
      authenticate(_front, _cut.fa, _hashes, _block, _length);
      authenticate(_back, _cut.ba, _hashes, _block, _length);
    }
    uint256 _fStart = _cut.fa * _block;
    uint256 _bStart = _cut.ba * _block;
    if (
      _cut.fpos < _fStart || _cut.fpos > _fStart + _front.length ||
      _cut.bpos < _bStart || _cut.bpos > _bStart + _back.length || _cut.fpos > _cut.bpos
    ) {
      revert SliceShort();
    }
    // The windows, cut to the bytes between the cursors.
    uint256 _fEnd = _fStart + _front.length < _cut.bpos ? _fStart + _front.length : _cut.bpos;
    uint256 _bFrom = _bStart > _cut.fpos ? _bStart : _cut.fpos;
    bool _whole = _fEnd == _cut.bpos && _bFrom == _cut.fpos;
    IStage _stage = hub.verifier().stageOf(uint256(bytes32(_state[32:64])));
    try _stage.trial(
      _state, _front[_cut.fpos - _fStart:_fEnd - _fStart],
      _back[_bFrom - _bStart:_cut.bpos - _bStart], "", _units
    ) returns (bytes memory _next, uint256 _fr, uint256 _br) {
      if (_fr + _br > _cut.bpos - _cut.fpos) {
        // The cursors crossed: the proof ran out, as natively.
        reject(_batch, ProofExhausted.selector);
        return;
      }
      settle(_batch, _next, _cut.fpos + _fr, _cut.bpos - _br);
    } catch (bytes memory _why) {
      bytes4 _selector = _why.length >= 4 ? bytes4(_why) : bytes4(0);
      if (_selector == ProofExhausted.selector) {
        if (!_whole) {
          revert SliceShort();
        }
        reject(_batch, _selector);
        return;
      }
      if (content(_selector)) {
        reject(_batch, _selector);
        return;
      }
      assembly ("memory-safe") {
        revert(add(_why, 32), mload(_why))
      }
    }
  }

  /**
    Revert with `WindowNotUploaded` unless `window` is the upload's blocks from
    block `first` on: whole blocks, the last short only if it is the upload's
    last.
  */
  function authenticate (
    bytes calldata _window,
    uint256 _first,
    bytes32[] calldata _hashes,
    uint256 _block,
    uint256 _length
  ) private pure {
    uint256 _at = 0;
    for (uint256 k = _first; _at < _window.length; ++k) {
      uint256 _end = _at + _block;
      if (_end > _window.length) {
        // A short block is the upload's last, whole.
        if (k * _block + (_window.length - _at) != _length) {
          revert WindowNotUploaded();
        }
        _end = _window.length;
      }
      if (k >= _hashes.length || keccak256(_window[_at:_end]) != _hashes[k]) {
        revert WindowNotUploaded();
      }
      _at = _end;
    }
  }

  /// Session 1 moved to `next`: on, claimed, or rejected for bytes left unread.
  function settle (
    bytes32 _batch,
    bytes memory _next,
    uint256 _fpos,
    uint256 _bpos
  ) private {
    uint256 _phase;
    assembly ("memory-safe") {
      _phase := mload(add(_next, 64))
    }
    if (_phase == Ph.DONE) {
      if (_fpos != _bpos) {
        reject(_batch, ProofNotConsumed.selector);
        return;
      }
      sessions[_batch] = CLAIMED;
      claimedAt[_batch] = keccak256(_next);
      emit Claimed(_batch);
      return;
    }
    sessions[_batch] = keccak256(abi.encode(keccak256(_next), _fpos, _bpos));
    emit Advanced(_batch, _fpos, _bpos);
  }

  function reject (
    bytes32 _batch,
    bytes4 _selector
  ) private {
    sessions[_batch] = CLAIMED;
    hub.record(_batch, REJECTED);
    emit Rejected(_batch, _selector);
  }

  /**
    A session 2's name: the batch, its opener and the link that pins the
    opening's chunks.
  */
  function openingId (
    bytes32 _batch,
    address _opener,
    bytes32 _link
  ) public pure returns (bytes32) {
    return keccak256(abi.encode(_batch, _opener, _link));
  }

  /**
    Open a session 2 of `batch`, whose session 1 reached the deferred claim in
    `state`: an opening of the hub's program at the bus's point and the
    deferred claim's, its chunks pinned by `link` (as `Verifier.open`'s are).

    @param _batch The batch; reverts with `NoSession` unless its session 1
      ended in `state`.
    @param _state The state session 1 ended in.
    @param _header The batch's header; reverts with `NotTheBatch` unless it is
      the one session 1 was opened with.
    @param _link The head of the chain that pins the opening's chunks.

    @return _id The session's name.
  */
  function openTwo (
    bytes32 _batch,
    bytes calldata _state,
    bytes calldata _header,
    bytes32 _link
  ) external returns (bytes32 _id) {
    if (claimedAt[_batch] == 0 || claimedAt[_batch] != keccak256(_state)) {
      revert NoSession();
    }
    if (keccak256(_header) != headerOf[_batch]) {
      revert NotTheBatch();
    }
    _id = openingId(_batch, msg.sender, _link);
    if (openings[_id] != 0) {
      revert SessionOpen();
    }
    openings[_id] = keccak256(abi.encode(keccak256(openingState(_state, _header)), _link));
  }

  /**
    The state a session 2 starts from: the bus's point and the deferred claim,
    in a transcript of the opening's own.

    @param _state The state session 1 ended in.
    @param _header The batch's header.

    @return _ The encoded state.
  */
  function openingState (
    bytes calldata _state,
    bytes calldata _header
  ) public view returns (bytes memory) {
    State memory s = abi.decode(_state, (State));
    uint256 _lb = s.head[Hd.LOG_BYTECODE];
    uint256[] memory _bus = new uint256[](_lb + s.bslot.length);
    for (uint256 k = 0; k < _bus.length; ++k) {
      _bus[k] = k < _lb ? s.zeta[k] : s.bslot[k - _lb];
    }
    return Init.opening(
      bytes32(s.head[Hd.IV]), _lb, hub.programRoot(), hub.programRate(),
      bytes32(s.head[Hd.PUBLIC_INPUT]), _bus, claimOf(_header)
    );
  }

  /**
    Run a session 2's next pinned chunk, as `Verifier.advance` runs one. At the
    end, the values the opening sent are held to the ones the node claimed: the
    bus's, from session 1's state, and the deferred one, from the header.
    Equal records ACCEPTED; else REJECTED.

    @param _batch The batch.
    @param _link The link the session was opened with.
    @param _state The encoded state the session stands at.
    @param _front The chunk's front slice.
    @param _back The chunk's back slice.
    @param _units How many units the chunk runs.
    @param _nextLink The next chunk's link, zero after the last.
    @param _claimed Session 1's final state, at the end; empty before.
    @param _header The batch's header, at the end; empty before.
  */
  function advanceTwo (
    bytes32 _batch,
    bytes32 _link,
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    uint256 _units,
    bytes32 _nextLink,
    bytes calldata _claimed,
    bytes calldata _header
  ) external {
    bytes32 _id = openingId(_batch, msg.sender, _link);
    bytes32 _chunk = keccak256(abi.encode(keccak256(_front), keccak256(_back), _units, _nextLink));
    if (openings[_id] != keccak256(abi.encode(keccak256(_state), _chunk))) {
      revert NoSession();
    }
    bytes memory _next =
      hub.verifier().stageOf(uint256(bytes32(_state[32:64]))).run(_state, _front, _back, "", _units);
    uint256 _phase;
    assembly ("memory-safe") {
      _phase := mload(add(_next, 64))
    }
    if (_phase != Ph.DONE) {
      if (_nextLink == 0) {
        revert ChunksMismatch();
      }
      openings[_id] = keccak256(abi.encode(keccak256(_next), _nextLink));
      return;
    }
    if (_nextLink != 0) {
      revert ChunksMismatch();
    }
    if (keccak256(_claimed) != claimedAt[_batch] || keccak256(_header) != headerOf[_batch]) {
      revert NotTheBatch();
    }
    openings[_id] = bytes32(uint256(1));
    State memory _end = abi.decode(_next, (State));
    State memory _one = abi.decode(_claimed, (State));
    uint256[] memory _claim = claimOf(_header);
    if (
      _end.head[Hd.SENT_BUS] == _one.head[Hd.BYTECODE_VALUE] &&
      _end.head[Hd.SENT_DEFER] == _claim[_claim.length - 1]
    ) {
      hub.record(_batch, ACCEPTED);
    } else {
      hub.record(_batch, REJECTED);
      emit Rejected(_batch, bytes4(0));
    }
  }
}

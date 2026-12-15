// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { F } from "../verifier/F.sol";
import { Caps } from "./Caps.sol";
import { Codec } from "../machine/Codec.sol";

/// An upload is appended to after it was closed, or after a short block.
error UploadClosed ();

/// An append brings no bytes, or a close finds none.
error EmptyUpload ();

/// An upload would grow past `MAX_BYTES`.
error UploadTooLong ();

/// An entry names a machine there is none of, or a program other than its
/// machine's for its kind.
error WrongProgram ();

/// An entry's outputs are not for this chain, this hub and its machine, or do
/// not read, or its payload is not the one they sign.
error WrongOutputs ();

/// An upload would hold more than `MAX_ENTRIES` entries.
error TooManyEntries ();

/// Only the hub closes a batch.
error NotHub ();

/// What uploads reads of the hub: its program's size, which a shape's layout depends on.
interface IHubShape {
  function logBytecode () external view returns (uint256);
}

/// What the uploads read of the hub that deployed them.
interface MachinePrograms {

  /// How many machines there are.
  function count () external view returns (uint256);

  /// The program a machine fixed for a kind of message at its creation, or 0.
  function programOf (
    uint256 _machine,
    uint256 _kind
  ) external view returns (bytes32);
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Uploads
  @author Tim Clancy <tim-clancy.gwei>

  The bytes of a posted batch's aggregate proof, uploaded in parts
  (`docs/posted-batches.md`, "Upload"). An upload belongs to the account that
  appends to it: its id is `H(sender, nonce)`, so nobody else can add to it or
  close it. Its bytes stay in calldata; this contract keeps only a fingerprint
  of them that no cut of the bytes into transactions changes.

  The bytes are taken in blocks of `BLOCK` bytes at their absolute positions,
  the last of which may be short; nothing is appended after a short block. The
  upload keeps `chain`, a Keccak-256 chain over the blocks' hashes, and its
  length. Its fingerprint is `H(UPLOAD | chain | length | 0)`.

  Closing fixes the bytes. What they mean is the hub's to judge
  (`Hub.postMessages`), never this contract's.

  @custom:date December 14th, 2026.
*/
contract Uploads {

  /**
    An upload: the chain of its blocks' hashes, its length, whether it ended
    with a short block, and whether it was closed.
  */
  struct Upload {
    bytes32 chain;
    uint64 length;
    bool short;
    bool closed;
  }

  /// The bytes a block holds; the last block of an upload may hold fewer.
  uint256 public constant BLOCK = 4096;

  /// The bytes an upload holds, at most.
  uint256 public constant MAX_BYTES = 512 * 1024;

  /// The tag a fingerprint's hash starts with, a 16-byte cell.
  bytes16 public constant UPLOAD = "pcs/upld";

  /// Every upload, by id.
  mapping (
    bytes32 _id => Upload _upload
  ) public uploads;

  /**
    An upload's entry stream (`docs/posted-standard.md`, "Message"): the chain
    of its message words, how many entries it holds, whether a batch closed it,
    and the machines it names in the order first named.
  */
  struct Stream {
    bytes32 words;
    uint64 count;
    bool batched;
    uint256[] machines;
  }

  /// The entries an upload holds, at most: a batch's.
  uint256 public constant MAX_ENTRIES = 256;

  /// The bytes of a credential's outputs before its tags.
  uint256 public constant OUTPUT_HEAD = 160;

  /// The hub that deployed these uploads, whose machines entries are for.
  address public immutable hub;

  /// Each upload's entry stream, by id.
  mapping (
    bytes32 _id => Stream _stream
  ) private streams;

  /// Each upload's running entries hash for each machine it names.
  mapping (
    bytes32 _id => mapping ( uint256 _machine => bytes32 _e )
  ) public entriesOf;

  /// How many entries each upload holds for each machine it names.
  mapping (
    bytes32 _id => mapping ( uint256 _machine => uint256 _count )
  ) public countOf;

  /**
    `sender` appended to upload `id` its entry `index`, a message of `kind` for
    `machine` whose word is `word`. The entry's bytes are this transaction's
    calldata.

    @param id The upload's id.
    @param machine The machine the message is for.
    @param kind The kind of message.
    @param index The entry's place in the upload.
    @param word The message word.
  */
  event Entry (
    bytes32 indexed id,
    uint256 indexed machine,
    uint256 kind,
    uint256 index,
    bytes32 word
  );

  /// The hub is the deployer.
  constructor () {
    hub = msg.sender;
  }

  /**
    `sender` appended `bytes` bytes to upload `id`, which now holds `length`.

    @param id The upload's id.
    @param sender Its owner.
    @param length Its length after the append.
  */
  event Appended (
    bytes32 indexed id,
    address indexed sender,
    uint256 length
  );

  /**
    Upload `id` was closed with fingerprint `fingerprint` over `length` bytes.

    @param id The upload's id.
    @param fingerprint Its fingerprint.
    @param length Its length.
  */
  event Closed (
    bytes32 indexed id,
    bytes32 fingerprint,
    uint256 length
  );

  /**
    The id of `sender`'s upload of nonce `nonce`.

    @param _sender The upload's owner.
    @param _nonce Any number the owner has not used.

    @return _ `keccak256(abi.encode(sender, nonce))`.
  */
  function id (
    address _sender,
    uint256 _nonce
  ) public pure returns (bytes32) {
    return keccak256(abi.encode(_sender, _nonce));
  }

  /**
    Append `chunk` to the caller's upload of nonce `nonce`. Every block of the
    chunk is a whole `BLOCK` bytes but its last, which may be short; a short
    block ends the upload's appends. So an append that leaves the upload at a
    length that is no multiple of `BLOCK` was its last.

    @param _nonce The upload's nonce.
    @param _chunk The bytes; reverts with `EmptyUpload` if there are none,
      `UploadClosed` if the upload was closed or ended in a short block, and
      `UploadTooLong` past `MAX_BYTES`.
  */
  function append (
    uint256 _nonce,
    bytes calldata _chunk
  ) external {
    bytes32 _id = id(msg.sender, _nonce);
    Upload storage u = uploads[_id];
    if (_chunk.length == 0) {
      revert EmptyUpload();
    }
    if (u.closed || u.short) {
      revert UploadClosed();
    }
    uint256 _length = uint256(u.length) + _chunk.length;
    if (_length > MAX_BYTES) {
      revert UploadTooLong();
    }
    // The first block holds the shape: one outside the caps is never uploaded (`Caps`).
    if (u.length == 0) {
      Caps.check(_chunk, IHubShape(hub).logBytecode());
    }
    bytes32 _chain = u.chain;
    for (uint256 at = 0; at < _chunk.length; at += BLOCK) {
      uint256 _end = at + BLOCK < _chunk.length ? at + BLOCK : _chunk.length;
      _chain = keccak256(abi.encode(_chain, keccak256(_chunk[at:_end])));
    }
    u.chain = _chain;
    u.length = uint64(_length);
    u.short = _chunk.length % BLOCK != 0;
    emit Appended(_id, msg.sender, _length);
  }

  /**
    Close the caller's upload of nonce `nonce`: its bytes are fixed from now on.

    @param _nonce The upload's nonce; reverts with `EmptyUpload` if it holds no
      bytes, and `UploadClosed` if it was closed.
  */
  function close (
    uint256 _nonce
  ) external {
    bytes32 _id = id(msg.sender, _nonce);
    Upload storage u = uploads[_id];
    if (u.length == 0) {
      revert EmptyUpload();
    }
    if (u.closed) {
      revert UploadClosed();
    }
    u.closed = true;
    emit Closed(_id, fingerprint(u.chain, u.length), u.length);
  }

  /**
    Append an entry to the caller's upload of nonce `nonce`: a message of
    `kind` for `machine`, made by the program `pid`, with its credential's
    `outputs` and its `payload`. The hub's checks are made here, at append, so
    that a closed batch holds no entry the hub would refuse: the machine exists
    and fixed `pid` for `kind` at its creation; the outputs name this chain,
    this hub and the machine, and sign the payload's hash. The entry moves the
    machine's running hash, `H(e, H(entry))`, `H(entry)` being
    `H(machine | kind | pid | flat(outputs) | flat(payload))` with `flat` the
    standard's stream hash (`Codec.flat`), and the chain of message words.

    @param _nonce The upload's nonce; reverts with `UploadClosed` once the
      upload is closed, and `TooManyEntries` past `MAX_ENTRIES`.
    @param _machine The machine; reverts with `WrongProgram` unless it exists
      and fixed `pid` for `kind`.
    @param _kind The kind of message.
    @param _pid The credential program's id.
    @param _outputs The credential's outputs; reverts with `WrongOutputs`
      unless they read and are for this chain, hub and machine, and sign the
      payload.
    @param _payload The message's payload.
  */
  function appendEntry (
    uint256 _nonce,
    uint256 _machine,
    uint256 _kind,
    bytes32 _pid,
    bytes calldata _outputs,
    bytes calldata _payload
  ) external {
    bytes32 _id = id(msg.sender, _nonce);
    if (uploads[_id].closed) {
      revert UploadClosed();
    }
    _append(_id, _machine, _kind, _pid, _outputs, _payload);
  }

  /// An entry as `appendEntries` takes it: `appendEntry`'s arguments but the nonce.
  struct EntryIn {
    uint256 machine;
    uint256 kind;
    bytes32 pid;
    bytes outputs;
    bytes payload;
  }

  /**
    Append entries to the caller's upload of nonce `nonce`, in order, each as
    `appendEntry` appends it, with the same checks and the same `Entry` log:
    a batch's entries in one call, and so in one transaction.

    @param _nonce The upload's nonce; reverts with `UploadClosed` once the
      upload is closed.
    @param _entries The entries; reverts as `appendEntry` would at the first
      it refuses.
  */
  function appendEntries (
    uint256 _nonce,
    EntryIn[] calldata _entries
  ) external {
    bytes32 _id = id(msg.sender, _nonce);
    if (uploads[_id].closed) {
      revert UploadClosed();
    }
    for (uint256 i = 0; i < _entries.length; i++) {
      EntryIn calldata e = _entries[i];
      _append(_id, e.machine, e.kind, e.pid, e.outputs, e.payload);
    }
  }

  /// `appendEntry`'s work, for the upload `_id`, open.
  function _append (
    bytes32 _id,
    uint256 _machine,
    uint256 _kind,
    bytes32 _pid,
    bytes calldata _outputs,
    bytes calldata _payload
  ) internal {
    Stream storage s = streams[_id];
    if (s.count >= MAX_ENTRIES) {
      revert TooManyEntries();
    }
    if (
      _machine >= MachinePrograms(hub).count() ||
      _pid == 0 ||
      MachinePrograms(hub).programOf(_machine, _kind) != _pid
    ) {
      revert WrongProgram();
    }
    if (
      _outputs.length < OUTPUT_HEAD ||
      _outputs.length % 32 != 0 ||
      _outputs.length > OUTPUT_HEAD + 32 * (MAX_ENTRIES + 1) ||
      _payload.length > Codec.MAX_BYTES ||
      bytes32(_outputs[0:32]) != keccak256(_payload) ||
      uint256(bytes32(_outputs[32:64])) != block.chainid ||
      uint256(bytes32(_outputs[64:96])) != uint256(uint160(hub)) ||
      uint256(bytes32(_outputs[96:128])) != _machine
    ) {
      revert WrongOutputs();
    }
    bytes32 _outputsHash = keccak256(_outputs);
    bytes32 _entry = keccak256(
      abi.encodePacked(
        _machine, _kind, _pid, Codec.flat(_outputs), Codec.flat(_payload)
      )
    );
    if (countOf[_id][_machine]++ == 0) {
      s.machines.push(_machine);
    }
    entriesOf[_id][_machine] =
      keccak256(abi.encodePacked(entriesOf[_id][_machine], _entry));
    bytes32 _word = keccak256(
      abi.encodePacked(_machine, _kind, _pid, _outputsHash, bytes16("hub/msg"))
    );
    s.words = keccak256(abi.encodePacked(s.words, _word));
    emit Entry(_id, _machine, _kind, s.count++, _word);
  }

  /**
    Close `sender`'s upload of nonce `nonce` into a batch, once: for the hub
    alone (`Hub.postMessages`). The upload must be closed.

    @param _sender The upload's owner.
    @param _nonce The upload's nonce; reverts with `UploadClosed` unless the
      upload is closed and no batch closed it before, and `EmptyUpload` if it
      holds no entry.

    @return _fingerprint The upload's fingerprint.
    @return _length Its length.
    @return _words The chain of its message words.
    @return _count How many entries it holds.
    @return _entries The batch's entries hash over each machine it names
      (`docs/posted-standard.md`, "Entries hash").
    @return _machines The machines, in ascending order.
    @return _es Each machine's running entries hash, in that order.
  */
  function closeBatch (
    address _sender,
    uint256 _nonce
  ) external returns (
    bytes32 _fingerprint,
    uint256 _length,
    bytes32 _words,
    uint256 _count,
    bytes32 _entries,
    uint256[] memory _machines,
    bytes32[] memory _es
  ) {
    if (msg.sender != hub) {
      revert NotHub();
    }
    bytes32 _id = id(_sender, _nonce);
    Upload storage u = uploads[_id];
    Stream storage s = streams[_id];
    if (!u.closed || s.batched) {
      revert UploadClosed();
    }
    if (s.count == 0) {
      revert EmptyUpload();
    }
    s.batched = true;
    _machines = s.machines;
    // Ascending, by insertion: at most `MAX_ENTRIES` machines.
    for (uint256 i = 1; i < _machines.length; ++i) {
      uint256 _m = _machines[i];
      uint256 j = i;
      while (j > 0 && _machines[j - 1] > _m) {
        _machines[j] = _machines[j - 1];
        --j;
      }
      _machines[j] = _m;
    }
    _es = new bytes32[](_machines.length);
    bytes memory _parts;
    for (uint256 k = 0; k < _machines.length; ++k) {
      _es[k] = entriesOf[_id][_machines[k]];
      _parts = abi.encodePacked(
        _parts, _machines[k], _es[k], countOf[_id][_machines[k]]
      );
    }
    return (
      fingerprint(u.chain, u.length), u.length, s.words, s.count,
      keccak256(_parts), _machines, _es
    );
  }

  /**
    The fingerprint of the bytes whose blocks chain to `chain` over `length`
    bytes.

    @param _chain The chain of the blocks' hashes.
    @param _length The length.

    @return _ `H(UPLOAD | chain | length | zero cell)`, 80 bytes: the tag a
      16-byte cell, the length a cell holding it little-endian, as a guest
      that rebuilt the bytes computes it (`docs/posted-standard.md`, "Upload").
  */
  function fingerprint (
    bytes32 _chain,
    uint256 _length
  ) public pure returns (bytes32) {
    return keccak256(
      abi.encodePacked(UPLOAD, _chain, bytes8(uint64(F.swap64(_length))), bytes24(0))
    );
  }

  /**
    A closed upload's fingerprint and length.

    @param _id The upload's id.

    @return _fingerprint Its fingerprint, or zero if it is not closed.
    @return _length Its length.
  */
  function closed (
    bytes32 _id
  ) external view returns (bytes32 _fingerprint, uint256 _length) {
    Upload storage u = uploads[_id];
    if (!u.closed) {
      return (0, 0);
    }
    return (fingerprint(u.chain, u.length), u.length);
  }
}

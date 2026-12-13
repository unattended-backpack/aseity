// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/// An upload is appended to after it was closed, or after a short block.
error UploadClosed ();

/// An append brings no bytes, or a close finds none.
error EmptyUpload ();

/// An upload would grow past `MAX_BYTES`.
error UploadTooLong ();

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
  length. Its fingerprint is `H(UPLOAD, chain, length)`.

  Closing fixes the bytes. What they mean is the hub's to judge
  (`Hub.postBatch`), never this contract's.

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

  /// The tag a fingerprint's hash starts with.
  bytes32 public constant UPLOAD = "pcs/upload";

  /// Every upload, by id.
  mapping (
    bytes32 _id => Upload _upload
  ) public uploads;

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
    The fingerprint of the bytes whose blocks chain to `chain` over `length`
    bytes.

    @param _chain The chain of the blocks' hashes.
    @param _length The length.

    @return _ `keccak256(abi.encode(UPLOAD, chain, length))`.
  */
  function fingerprint (
    bytes32 _chain,
    uint256 _length
  ) public pure returns (bytes32) {
    return keccak256(abi.encode(UPLOAD, _chain, _length));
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

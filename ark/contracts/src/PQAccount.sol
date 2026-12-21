// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { IAccount, IEntryPoint, PackedUserOperation } from
  "./interfaces/IEntryPoint.sol";
import { IPQVerifier } from "./interfaces/IPQVerifier.sol";
import { Receiver } from "solady/accounts/Receiver.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Post-Quantum Account
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  An ERC-4337 account whose sole authority is a hash-based signature. It
  holds no ECDSA owner, no guardian, no recovery key, and no upgrade path. The
  EntryPoint calls `validateUserOp`, and the account asks its verifier whether
  the operation's hash carries a valid signature under its public key. A
  quantum computer that recovers every ECDSA key on Ethereum learns nothing
  that moves this account's assets.

  The account answers to one verifier and one public key, and it may rotate
  both by an operation the current key signs. Rotation is the account's
  algorithm agility: a definitive parameter set, or another scheme entirely,
  arrives as a new verifier without a new address. To rule out a rotation to
  a key nobody holds, the new key must sign its own adoption.

  A public key is two words, `publicKeySeed` and `publicKeyRoot`, as the
  verifier takes them: for leanSPHINCS at 160 bits, `PK.seed` and `PK.root`,
  each 20 bytes at the start of its word. A leanSPHINCS message is 40 bytes,
  two words again: the account signs a 32-byte digest as the first, and leaves
  the second zero. Every digest it signs is already bound to its purpose, as
  below, so the eight further bytes carry nothing.

  Anyone may submit an operation: a public bundler, or the account's holder
  calling `handleOps` from any address that can pay for gas. That address
  needs no authority over the account, and the account repays it from its
  balance or its EntryPoint deposit.

  The account also takes signed calls directly, without the EntryPoint:
  `executeSigned` runs calls the key signed as `directDigest`, under the
  account's own counter `directNonce`. It repays nobody; it is for a holder
  who submits for themselves. It is payable, so the address that submits may
  send the account everything it holds beyond its transaction's gas, and the
  signature may name that address as the only one allowed to submit.

  The account signs messages for applications through ERC-1271. The key never
  signs an application's hash itself: it signs `messageDigest` of the hash, an
  EIP-712 digest under the account's own domain, which binds the signature to
  this account on this chain. A rotation's adoption and a direct execution are
  digests of other types under the same domain, and an operation's hash is
  the EntryPoint's, so no signature made for one purpose serves another.

  @custom:date December 10th, 2026.
*/
contract PQAccount is
  IAccount,
  Receiver {

  /**
    One call the account makes.

    @param target The address called.
    @param value The ether sent.
    @param data The calldata.
  */
  struct Call {
    address target;
    uint256 value;
    bytes data;
  }

  /// The caller is not the EntryPoint.
  error NotEntryPoint ();

  /// The caller is neither the EntryPoint nor the account itself.
  error NotEntryPointOrSelf ();

  /// The caller is not the account itself.
  error NotSelf ();

  /// The caller is not the factory.
  error NotFactory ();

  /// The account already has a key.
  error AlreadyInitialized ();

  /**
    A verifier has no code.

    @param verifier The offending verifier.
  */
  error InvalidVerifier (
    address verifier
  );

  /// The new key did not sign its adoption.
  error InvalidRotationSignature ();

  /// The key did not sign a direct execution's calls under the current counter.
  error InvalidSignature ();

  /**
    A direct execution names another address as the only one allowed to
    submit it.

    @param submitter The address the signature allows.
  */
  error NotSubmitter (
    address submitter
  );

  /**
    Emitted when the account runs a direct execution.

    @param nonce The counter it consumed.
    @param submitter The address that submitted it.
    @param value The ether that address sent the account with it.
  */
  event ExecutedSigned (
    uint256 indexed nonce,
    address indexed submitter,
    uint256 value
  );

  /**
    Emitted when the account takes a verifier and a public key, at creation and
    at each rotation.

    @param verifier The verifier.
    @param publicKeySeed The public key's first word.
    @param publicKeyRoot The public key's second word.
  */
  event KeySet (
    IPQVerifier indexed verifier,
    bytes32 publicKeySeed,
    bytes32 publicKeyRoot
  );

  /// The EIP-712 domain's type.
  bytes32 internal constant DOMAIN_TYPEHASH =
    keccak256(
      "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );

  /// The EIP-712 domain's name.
  bytes32 internal constant NAME_HASH = keccak256("PQAccount");

  /// The EIP-712 domain's version.
  bytes32 internal constant VERSION_HASH = keccak256("1");

  /// What the account's key signs for an application's hash (ERC-1271).
  bytes32 public constant MESSAGE_TYPEHASH =
    keccak256("PQAccountMessage(bytes32 hash)");

  /// What the new key signs to adopt itself in a rotation.
  bytes32 public constant ROTATION_TYPEHASH =
    keccak256(
      "PQAccountRotation(address verifier,bytes32 publicKeySeed,bytes32 publicKeyRoot)"
    );

  /**
    What the key signs for a direct execution: the calls, hashed as
    `keccak256(abi.encode(calls))`; the account's counter; and the only
    address allowed to submit, or zero for any.
  */
  bytes32 public constant DIRECT_TYPEHASH =
    keccak256(
      "PQAccountDirect(bytes32 callsHash,uint256 nonce,address submitter)"
    );

  /// The ERC-1271 value of a valid signature.
  bytes4 internal constant ERC1271_VALID = 0x1626ba7e;

  /// The ERC-1271 value of an invalid signature.
  bytes4 internal constant ERC1271_INVALID = 0xffffffff;

  /// The EntryPoint, the only caller of `validateUserOp`.
  IEntryPoint public immutable entryPoint;

  /// The factory, the only caller of `initialize`.
  address public immutable factory;

  /// The verifier of the account's signatures.
  IPQVerifier public verifier;

  /// The first word of the public key the account answers to: `PK.seed`.
  bytes32 public publicKeySeed;

  /// The second word of the public key the account answers to: `PK.root`.
  bytes32 public publicKeyRoot;

  /// The counter the next direct execution must be signed under.
  uint256 public directNonce;

  /**
    Construct the implementation the factory clones.

    @param _entryPoint The EntryPoint every clone trusts.
  */
  constructor (
    IEntryPoint _entryPoint
  ) {
    entryPoint = _entryPoint;
    factory = msg.sender;
  }

  /// Only the EntryPoint may call.
  modifier onlyEntryPoint () {
    if (msg.sender != address(entryPoint)) {
      revert NotEntryPoint();
    }
    _;
  }

  /// Only the EntryPoint or the account itself may call.
  modifier onlyEntryPointOrSelf () {
    if (msg.sender != address(entryPoint) && msg.sender != address(this)) {
      revert NotEntryPointOrSelf();
    }
    _;
  }

  /// Only the account itself may call.
  modifier onlySelf () {
    if (msg.sender != address(this)) {
      revert NotSelf();
    }
    _;
  }

  /**
    Give a new clone its verifier and public key, once, in the transaction that
    creates it.

    @param _verifier The verifier.
    @param _publicKeySeed The public key's first word.
    @param _publicKeyRoot The public key's second word.
  */
  function initialize (
    IPQVerifier _verifier,
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot
  ) external {
    if (msg.sender != factory) {
      revert NotFactory();
    }

    if (address(verifier) != address(0)) {
      revert AlreadyInitialized();
    }
    _setKey(_verifier, _publicKeySeed, _publicKeyRoot);
  }

  /**
    Validate a user operation: its hash must carry a valid signature under the
    account's key. An invalid signature returns one rather than reverting, as
    ERC-4337 asks. Then pay the EntryPoint what it is missing.

    @param _userOp The operation.
    @param _userOpHash The operation's hash, which commits to the EntryPoint,
      the chain, the account, and its nonce.
    @param _missingAccountFunds What the account owes the EntryPoint up front.

    @return _ Zero for a valid signature, one for an invalid one.
  */
  function validateUserOp (
    PackedUserOperation calldata _userOp,
    bytes32 _userOpHash,
    uint256 _missingAccountFunds
  ) external onlyEntryPoint returns (uint256) {
    uint256 _validationData = _isValid(_userOpHash, _userOp.signature) ? 0 : 1;
    if (_missingAccountFunds != 0) {
      assembly ("memory-safe") {
        pop(call(gas(), caller(), _missingAccountFunds, 0, 0, 0, 0))
      }
    }
    return _validationData;
  }

  /**
    Make one call.

    @param _target The address called.
    @param _value The ether sent.
    @param _data The calldata.
  */
  function execute (
    address _target,
    uint256 _value,
    bytes calldata _data
  ) external onlyEntryPointOrSelf {
    _call(_target, _value, _data);
  }

  /**
    Make several calls in order; any failure reverts them all.

    @param _calls The calls.
  */
  function executeBatch (
    Call[] calldata _calls
  ) external onlyEntryPointOrSelf {
    for (uint256 i = 0; i < _calls.length; i++) {
      _call(_calls[i].target, _calls[i].value, _calls[i].data);
    }
  }

  /**
    Run calls the account's key signed, submitted by anyone the signature
    allows, without the EntryPoint. The key signs `directDigest` of the calls,
    the current `directNonce`, and the allowed submitter; the counter moves on
    before the calls run. Any ether sent with the call stays with the account.
    A failing call reverts them all, the counter's move included. The account
    repays the submitter nothing.

    @param _calls The calls.
    @param _submitter The only address allowed to submit, or zero for any.
    @param _signature The key's signature of `directDigest`.
  */
  function executeSigned (
    Call[] calldata _calls,
    address _submitter,
    bytes calldata _signature
  ) external payable {
    if (_submitter != address(0) && msg.sender != _submitter) {
      revert NotSubmitter(_submitter);
    }
    uint256 _nonce = directNonce;
    if (!_isValid(directDigest(_calls, _nonce, _submitter), _signature)) {
      revert InvalidSignature();
    }
    directNonce = _nonce + 1;
    emit ExecutedSigned(_nonce, msg.sender, msg.value);
    for (uint256 i = 0; i < _calls.length; i++) {
      _call(_calls[i].target, _calls[i].value, _calls[i].data);
    }
  }

  /**
    Rotate to a new verifier and public key. Only the account may call, so only
    an operation the current key signs reaches it. The new key signs
    `rotationDigest` of itself, which proves someone holds it.

    @param _verifier The new verifier.
    @param _publicKeySeed The new public key's first word.
    @param _publicKeyRoot The new public key's second word.
    @param _signature The new key's signature of `rotationDigest`.
  */
  function rotate (
    IPQVerifier _verifier,
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot,
    bytes calldata _signature
  ) external onlySelf {
    if (address(_verifier).code.length == 0) {
      revert InvalidVerifier(address(_verifier));
    }

    if (
      !_verifier.verify(
        _publicKeySeed, _publicKeyRoot,
        rotationDigest(_verifier, _publicKeySeed, _publicKeyRoot), bytes32(0),
        _signature
      )
    ) {
      revert InvalidRotationSignature();
    }
    _setKey(_verifier, _publicKeySeed, _publicKeyRoot);
  }

  /**
    Check a signature for an application (ERC-1271): the account's key must have
    signed `messageDigest` of the hash. Never reverts on a bad signature.

    @param _hash The application's hash.
    @param _signature The signature of `messageDigest(_hash)`.

    @return _ `0x1626ba7e` for a valid signature, `0xffffffff` otherwise.
  */
  function isValidSignature (
    bytes32 _hash,
    bytes calldata _signature
  ) external view returns (bytes4) {
    return _isValid(messageDigest(_hash), _signature) ? ERC1271_VALID :
    ERC1271_INVALID;
  }

  /**
    What the account's key signs for an application's hash: the EIP-712 digest
    of `PQAccountMessage(hash)` under the account's domain.

    @param _hash The application's hash.

    @return _ The digest.
  */
  function messageDigest (
    bytes32 _hash
  ) public view returns (bytes32) {
    return _typedDigest(keccak256(abi.encode(MESSAGE_TYPEHASH, _hash)));
  }

  /**
    What a new key signs to adopt itself on this account on this chain: the
    EIP-712 digest of `PQAccountRotation(verifier, publicKeySeed,
    publicKeyRoot)` under the account's domain.

    @param _verifier The new verifier.
    @param _publicKeySeed The new public key's first word.
    @param _publicKeyRoot The new public key's second word.

    @return _ The digest.
  */
  function rotationDigest (
    IPQVerifier _verifier,
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot
  ) public view returns (bytes32) {
    return _typedDigest(
      keccak256(
        abi.encode(
          ROTATION_TYPEHASH, _verifier, _publicKeySeed, _publicKeyRoot
        )
      )
    );
  }

  /**
    What the key signs for a direct execution on this account on this chain:
    the EIP-712 digest of `PQAccountDirect(callsHash, nonce, submitter)` under
    the account's domain.

    @param _calls The calls.
    @param _nonce The counter the execution consumes.
    @param _submitter The only address allowed to submit, or zero for any.

    @return _ The digest.
  */
  function directDigest (
    Call[] calldata _calls,
    uint256 _nonce,
    address _submitter
  ) public view returns (bytes32) {
    return _typedDigest(
      keccak256(
        abi.encode(
          DIRECT_TYPEHASH, keccak256(abi.encode(_calls)), _nonce, _submitter
        )
      )
    );
  }

  /**
    The account's EIP-712 domain separator: name `PQAccount`, version `1`, this
    chain, this account.

    @return _ The separator.
  */
  function domainSeparator () public view returns (bytes32) {
    return keccak256(
      abi.encode(
        DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)
      )
    );
  }

  /**
    The account's EIP-712 domain (ERC-5267).

    @return _ `0x0f`: name, version, chain, and verifying contract.
    @return _ The domain's name.
    @return _ The domain's version.
    @return _ This chain.
    @return _ This account.
    @return _ Unused.
    @return _ Unused.
  */
  function eip712Domain () external view returns (
    bytes1, string memory, string memory, uint256, address, bytes32, uint256[]
    memory
  ) {
    return (hex"0f", "PQAccount", "1", block.chainid, address(this), bytes32(0),
    new uint256[](0));
  }

  /**
    The account's next nonce under key zero.

    @return _ The nonce.
  */
  function getNonce () external view returns (uint256) {
    return entryPoint.getNonce(address(this), 0);
  }

  /**
    Take a verifier and a public key, refusing a verifier with no code.

    @param _verifier The verifier.
    @param _publicKeySeed The public key's first word.
    @param _publicKeyRoot The public key's second word.
  */
  function _setKey (
    IPQVerifier _verifier,
    bytes32 _publicKeySeed,
    bytes32 _publicKeyRoot
  ) internal {
    if (address(_verifier).code.length == 0) {
      revert InvalidVerifier(address(_verifier));
    }
    verifier = _verifier;
    publicKeySeed = _publicKeySeed;
    publicKeyRoot = _publicKeyRoot;
    emit KeySet(_verifier, _publicKeySeed, _publicKeyRoot);
  }

  /**
    The EIP-712 digest of a struct under the account's domain.

    @param _structHash The struct's hash.

    @return _ The digest.
  */
  function _typedDigest (
    bytes32 _structHash
  ) internal view returns (bytes32) {
    return keccak256(
      abi.encodePacked("\x19\x01", domainSeparator(), _structHash)
    );
  }

  /**
    Whether the account's verifier accepts a signature of a message under the
    account's key. A verifier that reverts accepts nothing.

    @param _digest The digest signed, the message's first word; its second is
      zero.
    @param _signature The signature.

    @return _ Whether the signature is valid.
  */
  function _isValid (
    bytes32 _digest,
    bytes calldata _signature
  ) internal view returns (bool) {
    try verifier.verify(
      publicKeySeed, publicKeyRoot, _digest, bytes32(0), _signature
    ) returns (bool _valid) {
      return _valid;
    } catch {
      return false;
    }
  }

  /**
    Make one call, reverting with its revert if it fails.

    @param _target The address called.
    @param _value The ether sent.
    @param _data The calldata.
  */
  function _call (
    address _target,
    uint256 _value,
    bytes calldata _data
  ) internal {
    (bool _success, bytes memory _result) = _target.call{ value: _value }(
      _data
    );
    if (!_success) {
      assembly ("memory-safe") {
        revert(add(_result, 0x20), mload(_result))
      }
    }
  }
}


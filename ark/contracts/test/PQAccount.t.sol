// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

import { PackedUserOperation } from "../src/interfaces/IEntryPoint.sol";
import { IPQVerifier } from "../src/interfaces/IPQVerifier.sol";
import { PQAccount } from "../src/PQAccount.sol";
import { PQAccountFactory } from "../src/PQAccountFactory.sol";
import { Base } from "./Base.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Target
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A target that records its calls and can be told to revert.

  @custom:date December 10th, 2026.
*/
contract Target {

  /// The target refused the call.
  error Refused ();

  /// How many times `poke` was called.
  uint256 public calls;

  /// The ether `poke` received.
  uint256 public received;

  /// Record a call and its ether.
  function poke () external payable {
    calls++;
    received += msg.value;
  }

  /// Always revert.
  function refuse () external pure {
    revert Refused();
  }
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title AcceptAll
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A verifier that accepts everything, for the rotation tests.

  @custom:date December 10th, 2026.
*/
contract AcceptAll is
  IPQVerifier {

  /**
    Accept any signature.

    @return _ Always true.
  */
  function verify (
    bytes32,
    bytes32,
    bytes32,
    bytes32,
    bytes calldata
  ) external pure returns (bool) {
    return true;
  }
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Reverting
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A verifier that reverts, for the validation tests.

  @custom:date December 10th, 2026.
*/
contract Reverting is
  IPQVerifier {

  /**
    Revert on any signature.

    @return _ Never returns.
  */
  function verify (
    bytes32,
    bytes32,
    bytes32,
    bytes32,
    bytes calldata
  ) external pure returns (bool) {
    revert("no");
  }
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Post-Quantum Account Test
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The account and its factory through the real EntryPoint v0.9: creation by
  `initCode`, execution, rejection of bad signatures and replays, the access
  rules, and rotation.

  @custom:date December 10th, 2026.
*/
contract PQAccountTest is
  Base {

  /**
    Emitted when the account takes a verifier and a public key.

    @param verifier The verifier.
    @param publicKeySeed The public key's first word.
    @param publicKeyRoot The public key's second word.
  */
  event KeySet (
    IPQVerifier indexed verifier,
    bytes32 publicKeySeed,
    bytes32 publicKeyRoot
  );

  /// Alice's public key: the account's.
  Key internal alice;

  /// Mallory's public key, which has no authority over the account.
  Key internal mallory;

  /// Alice's account, at its counterfactual address.
  PQAccount internal account;

  /// A contract the account calls.
  Target internal target;

  /// An address the account pays.
  address internal recipient = makeAddr("recipient");

  /**
    Assert that an account answers to a key.

    @param _account The account.
    @param _publicKey The key.
  */
  function _assertKey (
    PQAccount _account,
    Key memory _publicKey
  ) internal view {
    assertEq(_account.publicKeySeed(), _publicKey.seed);
    assertEq(_account.publicKeyRoot(), _publicKey.root);
  }

  /**
    Deploy everything, make the keys, and fund Alice's account before it exists.
  */
  function setUp () public {
    _deploy();
    alice = _key("alice");
    mallory = _key("mallory");
    target = new Target();
    account = PQAccount(
      payable(factory.getAddress(verifier, alice.seed, alice.root))
    );
    vm.deal(address(account), 10 ether);
  }

  /**
    Create the account with a first operation that sends ether.

    @return _ The gas `handleOps` used.
  */
  function _create () internal returns (uint256) {
    return _submit(
      _signOp(_createOp(alice, _execute(recipient, 1 ether, "")), "alice")
    );
  }

  /**
    The first operation creates the account through `initCode` and makes its
    call.
  */
  function test_createByInitCode () public {
    assertEq(address(account).code.length, 0);
    uint256 _gasUsed = _create();
    emit log_named_uint("handleOps gas, create and send ether", _gasUsed);
    assertGt(address(account).code.length, 0);
    assertEq(recipient.balance, 1 ether);
    assertEq(address(account.verifier()), address(verifier));
    _assertKey(account, alice);
    assertEq(address(account.entryPoint()), address(ENTRY_POINT));
    assertEq(account.getNonce(), 1);
  }

  /// A deployed account calls a contract with ether.
  function test_secondOperation () public {
    _create();
    uint256 _gasUsed =
      _submit(
        _signOp(
          _userOperation(
            address(account),
            _execute(
              address(target), 0.5 ether, abi.encodeCall(Target.poke, ())
            )
          ), "alice"
        )
      );
    emit log_named_uint(
      "handleOps gas, deployed account calls a contract", _gasUsed
    );
    assertEq(target.calls(), 1);
    assertEq(target.received(), 0.5 ether);
    assertEq(account.getNonce(), 2);
  }

  /// A batch makes every call in order.
  function test_executeBatch () public {
    _create();
    PQAccount.Call[] memory _calls = new PQAccount.Call[](3);
    _calls[0] = PQAccount.Call(
      address(target), 0, abi.encodeCall(Target.poke, ())
    );
    _calls[1] = PQAccount.Call(
      address(target), 1 wei, abi.encodeCall(Target.poke, ())
    );
    _calls[2] = PQAccount.Call(recipient, 2 ether, "");
    _submit(
      _signOp(
        _userOperation(
          address(account), abi.encodeCall(PQAccount.executeBatch, (_calls))
        ), "alice"
      )
    );
    assertEq(target.calls(), 2);
    assertEq(recipient.balance, 3 ether);
  }

  /// A batch whose call reverts executes nothing, and the nonce is still spent.
  function test_executeBatchRevertsWhole () public {
    _create();
    PQAccount.Call[] memory _calls = new PQAccount.Call[](2);
    _calls[0] = PQAccount.Call(
      address(target), 0, abi.encodeCall(Target.poke, ())
    );
    _calls[1] = PQAccount.Call(
      address(target), 0, abi.encodeCall(Target.refuse, ())
    );
    _submit(
      _signOp(
        _userOperation(
          address(account), abi.encodeCall(PQAccount.executeBatch, (_calls))
        ), "alice"
      )
    );
    assertEq(target.calls(), 0);
    assertEq(account.getNonce(), 2);
  }

  /// Another key's signature fails validation.
  function test_wrongKeyRejected () public {
    PackedUserOperation memory _op =
      _signOp(_createOp(alice, _execute(recipient, 1 ether, "")), "mallory");
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _op;
    vm.expectRevert(
      abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error")
    );
    vm.prank(bundler, bundler);
    ENTRY_POINT.handleOps(_ops, bundler);
  }

  /// A flipped bit of the signature fails validation.
  function test_tamperedSignatureRejected () public {
    _create();
    PackedUserOperation memory _op =
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "alice"
      );
    _op.signature[100] ^= 0x01;
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _op;
    vm.expectRevert(
      abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error")
    );
    vm.prank(bundler, bundler);
    ENTRY_POINT.handleOps(_ops, bundler);
  }

  /// A valid signature over a changed operation is no signature of it.
  function test_changedOperationRejected () public {
    _create();
    PackedUserOperation memory _op =
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "alice"
      );
    _op.callData = _execute(makeAddr("thief"), 9 ether, "");
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _op;
    vm.expectRevert(
      abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error")
    );
    vm.prank(bundler, bundler);
    ENTRY_POINT.handleOps(_ops, bundler);
  }

  /// A submitted operation cannot be submitted again.
  function test_replayRejected () public {
    _create();
    PackedUserOperation memory _op =
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "alice"
      );
    _submit(_op);
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _op;
    vm.expectRevert(
      abi.encodeWithSelector(
        FailedOp.selector, 0, "AA25 invalid account nonce"
      )
    );
    vm.prank(bundler, bundler);
    ENTRY_POINT.handleOps(_ops, bundler);
  }

  /// An operation with no signature fails validation.
  function test_emptySignatureRejected () public {
    _create();
    PackedUserOperation memory _op =
      _userOperation(address(account), _execute(recipient, 1 ether, ""));
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _op;
    vm.expectRevert(
      abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error")
    );
    vm.prank(bundler, bundler);
    ENTRY_POINT.handleOps(_ops, bundler);
  }

  /// Only the EntryPoint may call `validateUserOp`.
  function test_validateUserOpOnlyEntryPoint () public {
    _create();
    PackedUserOperation memory _op;
    vm.expectRevert(PQAccount.NotEntryPoint.selector);
    account.validateUserOp(_op, bytes32(0), 0);
  }

  /**
    Nobody but the EntryPoint and the account may make the account's calls.

    @param _caller Any other caller.
  */
  function testFuzz_executeOnlyEntryPointOrSelf (
    address _caller
  ) public {
    _create();
    vm.assume(_caller != address(ENTRY_POINT) && _caller != address(account));
    vm.startPrank(_caller);
    vm.expectRevert(PQAccount.NotEntryPointOrSelf.selector);
    account.execute(recipient, 1 ether, "");
    vm.expectRevert(PQAccount.NotEntryPointOrSelf.selector);
    account.executeBatch(new PQAccount.Call[](0));
    vm.stopPrank();
  }

  /**
    Nobody but the account may rotate it.

    @param _caller Any other caller.
  */
  function testFuzz_rotateOnlySelf (
    address _caller
  ) public {
    _create();
    vm.assume(_caller != address(account));
    vm.prank(_caller);
    vm.expectRevert(PQAccount.NotSelf.selector);
    account.rotate(verifier, mallory.seed, mallory.root, "");
  }

  /// Even the EntryPoint may not rotate except through the account itself.
  function test_rotateNotFromEntryPoint () public {
    _create();
    vm.prank(address(ENTRY_POINT));
    vm.expectRevert(PQAccount.NotSelf.selector);
    account.rotate(verifier, mallory.seed, mallory.root, "");
  }

  /// Only the factory initializes, and only once.
  function test_initializeOnlyFactoryOnce () public {
    _create();
    vm.expectRevert(PQAccount.NotFactory.selector);
    account.initialize(verifier, mallory.seed, mallory.root);
    vm.prank(address(factory));
    vm.expectRevert(PQAccount.AlreadyInitialized.selector);
    account.initialize(verifier, mallory.seed, mallory.root);
  }

  /// The implementation itself answers to no key and cannot be given one.
  function test_implementationInert () public {
    PQAccount _implementation = factory.accountImplementation();
    assertEq(address(_implementation.verifier()), address(0));
    vm.expectRevert(PQAccount.NotFactory.selector);
    _implementation.initialize(verifier, mallory.seed, mallory.root);
  }

  /// A rotation the current key signs and the new key adopts takes effect.
  function test_rotate () public {
    _create();
    Key memory _bob = _key("bob");
    bytes memory _proof =
      _sign("bob", account.rotationDigest(verifier, _bob.seed, _bob.root));
    bytes memory _rotate =
      abi.encodeCall(
        PQAccount.rotate, (verifier, _bob.seed, _bob.root, _proof)
      );
    vm.expectEmit(address(account));
    emit KeySet(verifier, _bob.seed, _bob.root);
    uint256 _gasUsed =
      _submit(
        _signOp(
          _userOperation(
            address(account), _execute(address(account), 0, _rotate)
          ), "alice"
        )
      );
    emit log_named_uint("handleOps gas, rotation", _gasUsed);
    _assertKey(account, _bob);

    // The old key is dead; the new key drives the account.
    PackedUserOperation memory _stale =
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "alice"
      );
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _stale;
    vm.expectRevert(
      abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error")
    );
    vm.prank(bundler, bundler);
    ENTRY_POINT.handleOps(_ops, bundler);
    _submit(
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "bob"
      )
    );
    assertEq(recipient.balance, 2 ether);

    // The address is the one the first key fixed.
    assertEq(
      factory.getAddress(verifier, alice.seed, alice.root), address(account)
    );
  }

  /// A rotation to a key that did not sign its adoption does not happen.
  function test_rotateNeedsNewKeySignature () public {
    _create();
    Key memory _bob = _key("bob");
    bytes memory _wrong =
      _sign("mallory", account.rotationDigest(verifier, _bob.seed, _bob.root));
    bytes memory _rotate =
      abi.encodeCall(
        PQAccount.rotate, (verifier, _bob.seed, _bob.root, _wrong)
      );
    _submit(
      _signOp(
        _userOperation(
          address(account), _execute(address(account), 0, _rotate)
        ), "alice"
      )
    );
    _assertKey(account, alice);
    vm.prank(address(account));
    vm.expectRevert(PQAccount.InvalidRotationSignature.selector);
    account.rotate(verifier, _bob.seed, _bob.root, _wrong);
  }

  /// A rotation proof binds to its account: another account's does not serve.
  function test_rotationDigestBinds () public {
    _create();
    PQAccount _other =
      PQAccount(
        payable(factory.createAccount(verifier, mallory.seed, mallory.root))
      );
    assertTrue(
      account.rotationDigest(verifier, alice.seed, alice.root) !=
      _other.rotationDigest(verifier, alice.seed, alice.root)
    );
    assertTrue(
      account.rotationDigest(verifier, alice.seed, alice.root) !=
      account.rotationDigest(verifier, mallory.seed, mallory.root)
    );
    vm.chainId(10);
    bytes32 _elsewhere =
      account.rotationDigest(verifier, alice.seed, alice.root);
    vm.chainId(1);
    assertTrue(
      account.rotationDigest(verifier, alice.seed, alice.root) != _elsewhere
    );
  }

  /// A verifier with no code is refused.
  function test_rotateToVerifierWithoutCode () public {
    _create();
    vm.prank(address(account));
    vm.expectRevert(
      abi.encodeWithSelector(
        PQAccount.InvalidVerifier.selector, address(0xbeef)
      )
    );
    account.rotate(IPQVerifier(address(0xbeef)), alice.seed, alice.root, "");
  }

  /// The account may rotate to a new verifier: what agility looks like.
  function test_rotateVerifier () public {
    _create();
    IPQVerifier _next = _newVerifier();
    bytes memory _proof =
      _sign("alice", account.rotationDigest(_next, alice.seed, alice.root));
    bytes memory _rotate =
      abi.encodeCall(PQAccount.rotate, (_next, alice.seed, alice.root, _proof));
    _submit(
      _signOp(
        _userOperation(
          address(account), _execute(address(account), 0, _rotate)
        ), "alice"
      )
    );
    assertEq(address(account.verifier()), address(_next));
    _submit(
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "alice"
      )
    );
    assertEq(recipient.balance, 2 ether);
  }

  /// A verifier that reverts fails validation rather than reverting it.
  function test_revertingVerifierFailsValidation () public {
    _create();
    Reverting _bad = new Reverting();
    AcceptAll _accept = new AcceptAll();
    vm.prank(address(account));
    account.rotate(_accept, alice.seed, alice.root, "");
    vm.store(
      address(account), bytes32(0), bytes32(uint256(uint160(address(_bad))))
    );
    assertEq(address(account.verifier()), address(_bad));
    PackedUserOperation memory _op =
      _userOperation(address(account), _execute(recipient, 1 ether, ""));
    vm.prank(address(ENTRY_POINT));
    assertEq(account.validateUserOp(_op, bytes32(0), 0), 1);
  }

  /// The factory creates at the address it predicts, once.
  function test_factoryIdempotentAndPredictable () public {
    address _predicted =
      factory.getAddress(verifier, mallory.seed, mallory.root);
    address _created =
      factory.createAccount(verifier, mallory.seed, mallory.root);
    assertEq(_created, _predicted);
    assertEq(
      factory.createAccount(verifier, mallory.seed, mallory.root), _predicted
    );
    _assertKey(PQAccount(payable(_created)), mallory);
  }

  /// Creating someone else's account first gives the creator nothing.
  function test_frontRunCreationHarmless () public {
    vm.prank(makeAddr("stranger"));
    factory.createAccount(verifier, alice.seed, alice.root);
    _assertKey(account, alice);
    _submit(
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "alice"
      )
    );
    assertEq(recipient.balance, 1 ether);
  }

  /// The factory refuses a verifier with no code.
  function test_factoryRejectsVerifierWithoutCode () public {
    vm.expectRevert(
      abi.encodeWithSelector(
        PQAccount.InvalidVerifier.selector, address(0xbeef)
      )
    );
    factory.createAccount(IPQVerifier(address(0xbeef)), alice.seed, alice.root);
  }

  /// The account takes ether and answers the ERC-721 callback.
  function test_receivesEtherAndTokens () public {
    _create();
    (bool _ok, ) = address(account).call{ value: 1 ether }("");
    assertTrue(_ok);
    (bool _ok721, bytes memory _r721) = address(account).call(
      abi.encodeWithSignature(
        "onERC721Received(address,address,uint256,bytes)", address(0),
        address(0), 1, ""
      )
    );
    assertTrue(_ok721);
    assertEq(bytes4(abi.decode(_r721, (bytes32))), bytes4(0x150b7a02));
  }

  /// The account pays the bundler back from its own balance.
  function test_bundlerRepaid () public {
    vm.fee(1 gwei);
    vm.txGasPrice(2 gwei);
    uint256 _before = address(account).balance;
    _create();
    assertGt(bundler.balance, 0);
    assertEq(
      address(account).balance + bundler.balance + 1 ether +
      ENTRY_POINT.balanceOf(
        address(account)
      ), _before
    );
  }

  /**
    An account's code is Solady's minimal clone of the implementation, as the
    scripts expect.
  */
  function test_accountCodeIsClone () public {
    _create();
    assertEq(
      address(account).code,
      abi.encodePacked(
        hex"3d3d3d3d363d3d37363d73", address(factory.accountImplementation()),
        hex"5af43d3d93803e602a57fd5bf3"
      )
    );
  }

  /// An application's hash, signed through `messageDigest`, is valid.
  function test_isValidSignature () public {
    _create();
    bytes32 _hash = keccak256("an application's message");
    bytes memory _signature = _sign("alice", account.messageDigest(_hash));
    uint256 _before = gasleft();
    bytes4 _result = account.isValidSignature(_hash, _signature);
    emit log_named_uint("isValidSignature gas", _before - gasleft());
    assertEq(_result, bytes4(0x1626ba7e));
  }

  /// The digest is EIP-712 over the account's domain, rebuilt here by hand.
  function test_messageDigestIsTyped () public {
    _create();
    bytes32 _hash = keccak256("x");
    bytes32 _domain =
      keccak256(
        abi.encode(
          keccak256(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
          ), keccak256("PQAccount"), keccak256("1"), block.chainid,
          address(account)
        )
      );
    assertEq(account.domainSeparator(), _domain);
    bytes32 _expected =
      keccak256(
        abi.encodePacked(
          hex"1901", _domain,
          keccak256(
            abi.encode(keccak256("PQAccountMessage(bytes32 hash)"), _hash)
          )
        )
      );
    assertEq(account.messageDigest(_hash), _expected);
    (bytes1 _fields, string memory _name, string memory _version,
    uint256 _chainId, address _verifying, , ) = account.eip712Domain();
    assertEq(_fields, bytes1(0x0f));
    assertEq(_name, "PQAccount");
    assertEq(_version, "1");
    assertEq(_chainId, block.chainid);
    assertEq(_verifying, address(account));
  }

  /// The key's signature of the raw hash is not a signature of it.
  function test_isValidSignatureRejectsRawHash () public {
    _create();
    bytes32 _hash = keccak256("an application's message");
    assertEq(
      account.isValidSignature(_hash, _sign("alice", _hash)), bytes4(
        0xffffffff
      )
    );
  }

  /// Another key, a changed hash, or a malformed signature is invalid.
  function test_isValidSignatureRejects () public {
    _create();
    bytes32 _hash = keccak256("an application's message");
    assertEq(
      account.isValidSignature(
        _hash, _sign("mallory", account.messageDigest(_hash))
      ), bytes4(0xffffffff)
    );
    bytes memory _signature = _sign("alice", account.messageDigest(_hash));
    assertEq(
      account.isValidSignature(keccak256("another"), _signature),
      bytes4(0xffffffff)
    );
    assertEq(account.isValidSignature(_hash, ""), bytes4(0xffffffff));
    _signature[5000] ^= 0x80;
    assertEq(account.isValidSignature(_hash, _signature), bytes4(0xffffffff));
  }

  /**
    A message signed for one account is no signature for another of the same
    key.
  */
  function test_isValidSignatureBindsAccount () public {
    _create();
    IPQVerifier _other = _newVerifier();
    PQAccount _twin =
      PQAccount(payable(factory.createAccount(_other, alice.seed, alice.root)));
    bytes32 _hash = keccak256("an application's message");
    bytes memory _signature = _sign("alice", account.messageDigest(_hash));
    assertEq(account.isValidSignature(_hash, _signature), bytes4(0x1626ba7e));
    assertEq(_twin.isValidSignature(_hash, _signature), bytes4(0xffffffff));
  }

  /// A message signed on one chain is no signature on another.
  function test_isValidSignatureBindsChain () public {
    _create();
    bytes32 _hash = keccak256("an application's message");
    bytes memory _signature = _sign("alice", account.messageDigest(_hash));
    vm.chainId(10);
    assertEq(account.isValidSignature(_hash, _signature), bytes4(0xffffffff));
  }

  /// A rotation's adoption, offered as a message signature, is refused.
  function test_rotationProofIsNoMessageSignature () public {
    _create();
    bytes32 _digest = account.rotationDigest(verifier, alice.seed, alice.root);
    bytes memory _proof = _sign("alice", _digest);
    assertEq(account.isValidSignature(_digest, _proof), bytes4(0xffffffff));
  }

  /// Once rotated, the account signs messages with its new key alone.
  function test_isValidSignatureFollowsRotation () public {
    _create();
    Key memory _bob = _key("bob");
    bytes memory _proof =
      _sign("bob", account.rotationDigest(verifier, _bob.seed, _bob.root));
    vm.prank(address(account));
    account.rotate(verifier, _bob.seed, _bob.root, _proof);
    bytes32 _hash = keccak256("an application's message");
    assertEq(
      account.isValidSignature(
        _hash, _sign("alice", account.messageDigest(_hash))
      ), bytes4(0xffffffff)
    );
    assertEq(
      account.isValidSignature(
        _hash, _sign("bob", account.messageDigest(_hash))
      ), bytes4(0x1626ba7e)
    );
  }

  /**
    One call, as `executeSigned` takes it.

    @param _target The address called.
    @param _value The ether sent.
    @param _data The calldata.

    @return _ The calls.
  */
  function _one (
    address _target,
    uint256 _value,
    bytes memory _data
  ) internal pure returns (PQAccount.Call[] memory) {
    PQAccount.Call[] memory _calls = new PQAccount.Call[](1);
    _calls[0] = PQAccount.Call(_target, _value, _data);
    return _calls;
  }

  /**
    A key's signature of a direct execution of Alice's account.

    @param _name The key.
    @param _calls The calls.
    @param _nonce The counter.
    @param _submitter The allowed submitter.

    @return _ The signature.
  */
  function _signDirect (
    string memory _name,
    PQAccount.Call[] memory _calls,
    uint256 _nonce,
    address _submitter
  ) internal returns (bytes memory) {
    return _sign(_name, account.directDigest(_calls, _nonce, _submitter));
  }

  /**
    A direct execution runs its calls, keeps the ether sent with it, and moves
    the counter on.
  */
  function test_executeSigned () public {
    _create();
    address _head = makeAddr("head");
    vm.deal(_head, 2 ether);
    PQAccount.Call[] memory _calls = new PQAccount.Call[](2);
    _calls[0] = PQAccount.Call(
      address(target), 0.5 ether, abi.encodeCall(Target.poke, ())
    );
    _calls[1] = PQAccount.Call(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, _head);
    uint256 _accountBefore = address(account).balance;
    uint256 _recipientBefore = recipient.balance;
    vm.expectEmit(address(account));
    emit PQAccount.ExecutedSigned(0, _head, 2 ether);
    vm.prank(_head);
    uint256 _before = gasleft();
    account.executeSigned{ value: 2 ether }(_calls, _head, _signature);
    emit log_named_uint("executeSigned gas, two calls", _before - gasleft());
    assertEq(target.calls(), 1);
    assertEq(target.received(), 0.5 ether);
    assertEq(recipient.balance, _recipientBefore + 1 ether);
    assertEq(address(account).balance, _accountBefore + 2 ether - 1.5 ether);
    assertEq(_head.balance, 0);
    assertEq(account.directNonce(), 1);
  }

  /**
    One step of the relay chain: the head sends the account all it holds, and
    the account pays the next head its fixed sum in the same call.
  */
  function test_executeSignedFundsNextHead () public {
    _create();
    address _head = makeAddr("head");
    address _next = makeAddr("next");
    vm.deal(_head, 0.01 ether);
    bytes memory _call = _execute(recipient, 0.1 ether, "");
    PQAccount.Call[] memory _calls = new PQAccount.Call[](2);
    _calls[0] = PQAccount.Call(address(account), 0, _call);
    _calls[1] = PQAccount.Call(_next, 0.01 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, _head);
    vm.prank(_head);
    account.executeSigned{ value: 0.01 ether }(_calls, _head, _signature);
    assertEq(_head.balance, 0);
    assertEq(_next.balance, 0.01 ether);
    assertEq(recipient.balance, 1.1 ether);
  }

  /// A direct execution runs once.
  function test_executeSignedReplayRejected () public {
    _create();
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, address(0));
    account.executeSigned(_calls, address(0), _signature);
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _signature);
    assertEq(recipient.balance, 2 ether);
  }

  /// A signature under another counter is refused.
  function test_executeSignedWrongNonceRejected () public {
    _create();
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 1, address(0));
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _signature);
  }

  /// A signature naming a submitter is refused from anyone else.
  function test_executeSignedBindsSubmitter () public {
    _create();
    address _head = makeAddr("head");
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, _head);
    vm.expectRevert(
      abi.encodeWithSelector(PQAccount.NotSubmitter.selector, _head)
    );
    vm.prank(makeAddr("thief"));
    account.executeSigned(_calls, _head, _signature);

    // Claiming the signature allowed anyone changes the digest it must match.
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    vm.prank(makeAddr("thief"));
    account.executeSigned(_calls, address(0), _signature);
    vm.prank(_head);
    account.executeSigned(_calls, _head, _signature);
    assertEq(recipient.balance, 2 ether);
  }

  /// A signature naming no submitter is good from anyone.
  function testFuzz_executeSignedAnySubmitter (
    address _caller
  ) public {
    vm.assume(_caller != address(account));
    _create();
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, address(0));
    vm.prank(_caller);
    account.executeSigned(_calls, address(0), _signature);
    assertEq(recipient.balance, 2 ether);
  }

  /// Changed calls, or another key's signature, are refused.
  function test_executeSignedRejectsTamperingAndOtherKeys () public {
    _create();
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, address(0));
    PQAccount.Call[] memory _changed = _one(recipient, 2 ether, "");
    bytes memory _mallory = _signDirect("mallory", _calls, 0, address(0));
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_changed, address(0), _signature);
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _mallory);
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), "");
    assertEq(account.directNonce(), 0);
  }

  /// A direct execution signed for one account is refused by its twin.
  function test_executeSignedBindsAccount () public {
    _create();
    IPQVerifier _other = _newVerifier();
    PQAccount _twin =
      PQAccount(payable(factory.createAccount(_other, alice.seed, alice.root)));
    vm.deal(address(_twin), 10 ether);
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, address(0));
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    _twin.executeSigned(_calls, address(0), _signature);
  }

  /// A direct execution signed on one chain is refused on another.
  function test_executeSignedBindsChain () public {
    _create();
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _signature = _signDirect("alice", _calls, 0, address(0));
    vm.chainId(10);
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _signature);
  }

  /**
    No signature made for another purpose serves a direct execution, and a
    direct execution's signature serves no other purpose.
  */
  function test_executeSignedCrossPurpose () public {
    _create();
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes32 _digest = account.directDigest(_calls, 0, address(0));

    // An application's message whose hash is the direct digest.
    bytes memory _message = _sign("alice", account.messageDigest(_digest));
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _message);

    // A rotation's adoption.
    bytes memory _proof =
      _sign("alice", account.rotationDigest(verifier, alice.seed, alice.root));
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _proof);

    // A user operation's signature.
    PackedUserOperation memory _op =
      _signOp(
        _userOperation(address(account), _execute(recipient, 1 ether, "")),
        "alice"
      );
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _op.signature);

    // The other way: the direct signature as a message signature.
    bytes memory _direct = _sign("alice", _digest);
    assertEq(account.isValidSignature(_digest, _direct), bytes4(0xffffffff));

    // And as a user operation's signature.
    _op.signature = _direct;
    bytes32 _opHash = ENTRY_POINT.getUserOpHash(_op);
    vm.prank(address(ENTRY_POINT));
    assertEq(account.validateUserOp(_op, _opHash, 0), 1);
  }

  /// A failing call reverts the whole execution, the counter's move included.
  function test_executeSignedRevertsWhole () public {
    _create();
    PQAccount.Call[] memory _calls = new PQAccount.Call[](2);
    _calls[0] = PQAccount.Call(recipient, 1 ether, "");
    _calls[1] =
      PQAccount.Call(address(target), 0, abi.encodeCall(Target.refuse, ()));
    bytes memory _signature = _signDirect("alice", _calls, 0, address(0));
    vm.expectRevert(Target.Refused.selector);
    account.executeSigned(_calls, address(0), _signature);
    assertEq(recipient.balance, 1 ether);
    assertEq(account.directNonce(), 0);
  }

  /// Once rotated, the account takes direct executions from its new key alone.
  function test_executeSignedFollowsRotation () public {
    _create();
    Key memory _bob = _key("bob");
    bytes memory _proof =
      _sign("bob", account.rotationDigest(verifier, _bob.seed, _bob.root));
    vm.prank(address(account));
    account.rotate(verifier, _bob.seed, _bob.root, _proof);
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _old = _signDirect("alice", _calls, 0, address(0));
    bytes memory _new = _signDirect("bob", _calls, 0, address(0));
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _old);
    account.executeSigned(_calls, address(0), _new);
    assertEq(recipient.balance, 2 ether);
  }

  /**
    Direct executions and EntryPoint operations interleave on one account,
    each under its own counter: an operation signed before a direct
    execution still goes through after it, and the reverse.
  */
  function test_executeSignedInterleavesWithOperations () public {
    _create();
    assertEq(account.getNonce(), 1);

    // An operation signed now, submitted after a direct execution.
    PackedUserOperation memory _op = _signOp(
      _userOperation(address(account), _execute(recipient, 1 ether, "")), "alice"
    );
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    bytes memory _first = _signDirect("alice", _calls, 0, address(0));
    bytes memory _second = _signDirect("alice", _calls, 1, address(0));

    account.executeSigned(_calls, address(0), _first);
    assertEq(account.directNonce(), 1);
    assertEq(account.getNonce(), 1);

    _submit(_op);
    assertEq(account.getNonce(), 2);
    assertEq(account.directNonce(), 1);

    account.executeSigned(_calls, address(0), _second);
    assertEq(account.directNonce(), 2);
    assertEq(account.getNonce(), 2);
    assertEq(recipient.balance, 4 ether);

    // Neither path replays the other's spent signatures, nor its own.
    vm.expectRevert(PQAccount.InvalidSignature.selector);
    account.executeSigned(_calls, address(0), _first);
    PackedUserOperation[] memory _ops = new PackedUserOperation[](1);
    _ops[0] = _op;
    vm.expectRevert(
      abi.encodeWithSelector(FailedOp.selector, 0, "AA25 invalid account nonce")
    );
    vm.prank(bundler, bundler);
    ENTRY_POINT.handleOps(_ops, bundler);
  }

  /// The implementation runs no direct execution.
  function test_executeSignedImplementationInert () public {
    PQAccount _implementation = factory.accountImplementation();
    PQAccount.Call[] memory _calls = _one(recipient, 1 ether, "");
    vm.expectRevert();
    _implementation.executeSigned(_calls, address(0), "");
  }
}

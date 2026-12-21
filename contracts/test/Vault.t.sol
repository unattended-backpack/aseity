// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub, NotCreator, UnknownMachine } from "../src/hub/Hub.sol";
import {
  MachineVault, Envelope, NotPinned, NoExit, Paid, NotSent, Reserved,
  Forbidden, NoTarget, NotOwner
} from "../src/hub/MachineVault.sol";
import { Codec } from "../src/machine/Codec.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test } from "forge-std/Test.sol";

/// Refuses ether: an account a vault cannot pay.
contract Refuser {
  function call (address _to, bytes calldata _data) external {
    (bool _ok, ) = _to.call(_data);
    require(_ok, "the call failed");
  }
}

/// A target an exit calls: it writes `writes` fresh slots, so a call given
/// too little gas fails, and records what it was sent and who in the machine
/// it is from. Told to, it refuses, or executes another exit while it runs.
contract Target {
  error Nope ();

  bool public refuse;
  bytes public nested;
  bytes32 public seenOrigin;
  uint256 public seenValue;
  bytes public seenData;
  uint256 public filled;
  mapping (uint256 => uint256) private slots;

  function setRefuse (bool _refuse) external {
    refuse = _refuse;
  }

  function setNested (bytes calldata _nested) external {
    nested = _nested;
  }

  function hit (uint256 _writes) external payable {
    if (refuse) {
      revert Nope();
    }
    for (uint256 k = 0; k < _writes; ++k) {
      slots[filled++] = 1;
    }
    if (nested.length != 0) {
      (bool _ok, ) = msg.sender.call(nested);
      require(_ok, "the nested execution failed");
    }
    seenOrigin = MachineVault(msg.sender).origin();
    seenValue = msg.value;
    seenData = msg.data;
  }
}

/// The standard's posting, pinning and paying, with no proof: a configuration
/// with exits is put on the hub by writing the machine's storage.
contract VaultTest is Test {

  Hub hub;
  MachineVault vault;
  bytes32 constant KIND = keccak256("kind");
  bytes32 constant APP = keccak256("app");

  function setUp () public {
    hub = new Hub(
      Verifier(address(0)),
      Program({ iv: 0, logBytecode: 0, root: 0, logInvRate: 0 })
    );
    vault = new MachineVault(hub, KIND, APP, "vault", new bytes32[](0));
  }

  /// A vault given programs creates its machine fixing one for each kind of
  /// posted message, kind 1 first; one given none fixes none.
  function test_a_vault_fixes_its_machines_programs () public {
    bytes32[] memory _programs = new bytes32[](2);
    _programs[0] = keccak256("credential");
    _programs[1] = keccak256("reveal");
    MachineVault _fixed = new MachineVault(hub, KIND, APP, "fixed", _programs);
    assertEq(hub.programOf(_fixed.machine(), 1), _programs[0]);
    assertEq(hub.programOf(_fixed.machine(), 2), _programs[1]);
    assertEq(hub.programOf(_fixed.machine(), 3), bytes32(0));
    assertEq(hub.programOf(vault.machine(), 1), bytes32(0));
  }

  /// An account as an exit names it.
  function w (address _account) internal pure returns (bytes32) {
    return bytes32(uint256(uint160(_account)));
  }

  /// The zero hashes of the outbox, `z_0` to `z_32`.
  function zeros () internal pure returns (bytes32[33] memory _z) {
    for (uint256 k = 0; k < 32; ++k) {
      _z[k + 1] = Codec.hash(_z[k], _z[k]);
    }
  }

  /// The root of an outbox holding `leaves` from index 0, and the path of leaf
  /// `at`.
  function outbox (
    bytes32[] memory _leaves,
    uint256 _at
  ) internal pure returns (bytes32 _root, bytes32[32] memory _path) {
    bytes32[33] memory _z = zeros();
    bytes32[] memory _level = _leaves;
    for (uint256 k = 0; k < 32; ++k) {
      uint256 _sibling = _at ^ 1;
      _path[k] = _sibling < _level.length ? _level[_sibling] : _z[k];
      bytes32[] memory _up = new bytes32[]((_level.length + 1) / 2);
      for (uint256 i = 0; i < _up.length; ++i) {
        bytes32 _right = 2 * i + 1 < _level.length ? _level[2 * i + 1] : _z[k];
        _up[i] = Codec.hash(_level[2 * i], _right);
      }
      _level = _up;
      _at >>= 1;
    }
    _root = _level.length == 0 ? _z[32] : _level[0];
  }

  /// Put the machine at `configuration`, as a settlement would, and pin it.
  function settleAt (bytes32 _configuration) internal {
    standAt(_configuration);
    hub.pin(vault.machine());
  }

  /// Put the machine at `configuration`, as a settlement would, unpinned.
  function standAt (bytes32 _configuration) internal {
    // `machines` is slot 0 of the hub: a dynamic array of five-word structs.
    bytes32 _first = keccak256(abi.encode(uint256(0)));
    uint256 _index = vault.machine();
    vm.store(
      address(hub), bytes32(uint256(_first) + 5 * _index + 1), _configuration
    );
    (, bytes32 _now, , , ) = hub.machines(_index);
    assertEq(_now, _configuration, "the machine stands where it was put");
    assertEq(hub.configurationOf(_index), _configuration);
  }

  function test_the_vault_creates_and_alone_posts () public {
    uint256 _m = vault.machine();
    assertEq(hub.creators(_m), address(vault), "the vault created it");
    (bytes32 _kind, bytes32 _genesis, , , ) = hub.machines(_m);
    assertEq(_kind, KIND);
    assertEq(_genesis, vault.genesis(APP));
    assertEq(vault.empty(), zeros()[32], "the empty outbox");

    vm.expectRevert(NotCreator.selector);
    hub.post(_m, address(this), 0, "ab");
    vm.expectRevert(UnknownMachine.selector);
    hub.post(_m + 1, address(this), 0, "ab");

    address _alice = makeAddr("alice");
    vm.deal(_alice, 1 ether);
    vm.prank(_alice);
    bytes32 _c = vault.post{ value: 0.25 ether }("ab");
    assertEq(_c, hub.queued(_alice, 0.25 ether, "ab"));
    assertEq(_c, Codec.hash(
      keccak256(pad("ab")),
      Codec.hash(bytes32(uint256(uint160(_alice))), bytes32(uint256(0.25 ether)))
    ), "H(flat(message), H(origin, value))");
    assertEq(address(vault).balance, 0.25 ether, "the vault holds it");
    assertEq(address(hub).balance, 0, "the hub holds nothing");
    (bytes32 _queued, ) = hub.queue(_m, 0);
    assertEq(_queued, _c);
  }

  function test_only_cancel_posts_a_cancel () public {
    address _alice = makeAddr("alice");
    vm.deal(_alice, 1 ether);
    vm.startPrank(_alice);
    vm.expectRevert(Reserved.selector);
    vault.post(abi.encodePacked(bytes16("pcs/cncl"), uint256(3)));
    // A head of the tag is reserved whatever follows, or if nothing does.
    vm.expectRevert(Reserved.selector);
    vault.post("pcs/cncl");
    vm.expectRevert(Reserved.selector);
    vault.post(abi.encodePacked(bytes16("pcs/cncl"), "anything"));
    // A head that only starts with the tag is any message.
    vault.post("pcs/cncl!");
    vault.post(abi.encodePacked(bytes15("pcs/cncl"), uint8(1)));
    bytes32 _c = vault.cancel{ value: 2 }(3);
    vm.stopPrank();
    assertEq(_c, hub.queued(_alice, 2, abi.encodePacked(bytes16("pcs/cncl"), uint256(3))), "a cancel is its tag cell and its entry's number");
    assertEq(abi.encodePacked(vault.CANCEL(), uint256(3)).length, 48);
    (bytes32 _queued, ) = hub.queue(vault.machine(), 2);
    assertEq(_queued, _c);
  }

  /// `Codec.flat` of a one-byte stream: one chunk, then its length.
  function pad (bytes memory _s) internal pure returns (bytes memory) {
    bytes memory _out = new bytes(272 + 32);
    for (uint256 k = 0; k < _s.length; ++k) {
      _out[k] = _s[k];
    }
    _out[272] = bytes1(uint8(_s.length));
    return _out;
  }

  /// The vector `crates/aseity` checks the Rust standard against.
  function test_the_standard_agrees_with_rust () public view {
    address _alice = address(bytes20(hex"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"));
    address _bob = address(bytes20(hex"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"));
    assertEq(
      Codec.hash(
        bytes32(uint256(0x0101010101010101010101010101010101010101010101010101010101010101)),
        Codec.hash(bytes32(uint256(uint160(_alice))), bytes32(uint256(1 ether)))
      ),
      0x9b3c514369a0bea6ee7629128459b1b7c9d26f9d78c3715c67adba58e0955c30,
      "a queued commitment"
    );
    assertEq(
      vault.empty(),
      0x27ae5ba08d7291c96c8cbddcc148bf48a6d68c7974b94356f53754ef6171d757,
      "the empty outbox"
    );
    bytes32[] memory _leaves = new bytes32[](2);
    _leaves[0] = pay(_alice, 1);
    _leaves[1] = pay(_bob, 2);
    (bytes32 _root, ) = outbox(_leaves, 0);
    assertEq(
      _root,
      0x1b73bdd6fe5dbde279779f03ef776151206b4fd504da7a460b26dc1bbc4779ce,
      "an outbox of two exits"
    );
    assertEq(
      vault.configuration(Envelope({
        app: bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222)),
        inbox: bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111)),
        held: 3, outbox: _root, exits: 2,
        escrow: Codec.hash(vault.empty(), 0), posted: vault.POSTED_EMPTY()
      })),
      0x894bfd7641bc1a2cdfd3d0f7cf5b4e1caaf350ec56f052e75a5f6220706dcdf3,
      "a configuration"
    );
    assertEq(
      vault.exit(
        w(address(bytes20(hex"c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"))), 5,
        flatOf("pcs/call"),
        bytes32(uint256(0x0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c)),
        w(address(bytes20(hex"d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0")))
      ),
      0xbcbdd437b8f1af885da55a54df96cf633e4e0136fe70860c054ab59e3bf85139,
      "a call's leaf"
    );
  }

  function test_pin_keeps_the_configuration () public {
    uint256 _m = vault.machine();
    bytes32 _genesis = vault.genesis(APP);
    assertFalse(hub.pinned(_m, _genesis));
    assertEq(hub.pin(_m), _genesis);
    assertTrue(hub.pinned(_m, _genesis));
    assertEq(hub.pin(_m), _genesis, "pinning again changes nothing");
    vm.expectRevert(UnknownMachine.selector);
    hub.pin(_m + 1);
  }

  /// `Codec.flat` of a stream: its chunks of 272 bytes, zero-padded, then its
  /// length's eight bytes, little-endian, in a word.
  function flatOf (bytes memory _s) internal pure returns (bytes32) {
    uint256 _padded = (_s.length + 271) / 272 * 272;
    bytes memory _out = new bytes(_padded + 32);
    for (uint256 k = 0; k < _s.length; ++k) {
      _out[k] = _s[k];
    }
    for (uint256 k = 0; k < 8; ++k) {
      _out[_padded + k] = bytes1(uint8(_s.length >> (8 * k)));
    }
    return keccak256(_out);
  }

  /// The leaf of a payment of `value` wei to `to`: no data, from the machine
  /// itself, which `to` may give up.
  function pay (address _to, uint256 _value) internal view returns (bytes32) {
    return vault.exit(w(_to), _value, flatOf(""), 0, w(_to));
  }

  /// A configuration whose outbox holds `leaves`, and the path of each.
  function holding (
    bytes32[] memory _leaves,
    uint256 _held
  ) internal view returns (Envelope memory _e, bytes32[32][] memory _paths) {
    (bytes32 _root, ) = outbox(_leaves, 0);
    _paths = new bytes32[32][](_leaves.length);
    for (uint256 k = 0; k < _leaves.length; ++k) {
      (, _paths[k]) = outbox(_leaves, k);
    }
    _e = Envelope({
      app: APP, inbox: keccak256("inbox"), held: _held, outbox: _root,
      exits: _leaves.length, escrow: Codec.hash(vault.empty(), 0),
      posted: vault.POSTED_EMPTY()
    });
  }

  function test_payments_are_executed_once () public {
    address _alice = makeAddr("alice");
    address _bob = makeAddr("bob");
    Refuser _carol = new Refuser();
    vm.deal(address(vault), 10 ether);

    bytes32[] memory _leaves = new bytes32[](3);
    _leaves[0] = pay(_alice, 1 ether);
    _leaves[1] = pay(_bob, 2 ether);
    _leaves[2] = pay(address(_carol), 3 ether);
    (Envelope memory _e, bytes32[32][] memory _p) = holding(_leaves, 4 ether);
    bytes32 _empty = flatOf("");

    vm.expectRevert(NotPinned.selector);
    vault.execute(_e, 0, w(_alice), 1 ether, "", 0, w(_alice), _p[0]);
    settleAt(vault.configuration(_e));
    // The machine moves on: the pin keeps the configuration good.
    standAt(keccak256("elsewhere"));

    vm.expectRevert(NoExit.selector);
    vault.execute(_e, 0, w(_alice), 2 ether, "", 0, w(_alice), _p[0]);
    vm.expectRevert(NoExit.selector);
    vault.execute(_e, 1, w(_alice), 1 ether, "", 0, w(_alice), _p[0]);
    vm.expectRevert(NoExit.selector);
    vault.execute(_e, 0, w(_alice), 1 ether, "", 0, w(_bob), _p[0]);

    // Anyone executes a payment: the account it names is paid.
    vault.execute(_e, 0, w(_alice), 1 ether, "", 0, w(_alice), _p[0]);
    assertEq(_alice.balance, 1 ether);
    vm.expectRevert(Paid.selector);
    vault.execute(_e, 0, w(_alice), 1 ether, "", 0, w(_alice), _p[0]);

    // Its owner alone gives one up, and names where its wei goes.
    address _elsewhere = makeAddr("elsewhere");
    vm.expectRevert(NotOwner.selector);
    vault.abandon(_e, 1, w(_bob), 2 ether, _empty, 0, w(_bob), _p[1], _elsewhere);
    vm.prank(_bob);
    vault.abandon(_e, 1, w(_bob), 2 ether, _empty, 0, w(_bob), _p[1], _elsewhere);
    assertEq(_elsewhere.balance, 2 ether);
    assertEq(_bob.balance, 0);
    vm.expectRevert(Paid.selector);
    vault.execute(_e, 1, w(_bob), 2 ether, "", 0, w(_bob), _p[1]);

    // An account that takes no ether: executed, it reverts and stays open; its
    // owner gives it up to another.
    vm.expectRevert();
    vault.execute(_e, 2, w(address(_carol)), 3 ether, "", 0, w(address(_carol)), _p[2]);
    assertFalse(vault.paid(2));
    _carol.call(address(vault), abi.encodeCall(
      MachineVault.abandon,
      (_e, 2, w(address(_carol)), 3 ether, _empty, 0, w(address(_carol)), _p[2], _elsewhere)
    ));
    assertEq(_elsewhere.balance, 5 ether);
    assertTrue(vault.paid(2));

    // An exit beyond the count is none, even with a path to the root.
    Envelope memory _fewer = _e;
    _fewer.exits = 2;
    settleAt(vault.configuration(_fewer));
    vm.expectRevert(NoExit.selector);
    vault.execute(_fewer, 2, w(address(_carol)), 3 ether, "", 0, w(address(_carol)), _p[2]);
  }

  function test_the_configuration_the_machine_stands_at_needs_no_pin () public {
    address _alice = makeAddr("alice");
    vm.deal(address(vault), 10 ether);
    bytes32[] memory _leaves = new bytes32[](2);
    _leaves[0] = pay(_alice, 1 ether);
    _leaves[1] = pay(_alice, 2 ether);
    (Envelope memory _e, bytes32[32][] memory _p) = holding(_leaves, 3 ether);
    uint256 _m = vault.machine();

    standAt(vault.configuration(_e));
    vault.execute(_e, 0, w(_alice), 1 ether, "", 0, w(_alice), _p[0]);
    assertEq(_alice.balance, 1 ether);
    assertFalse(hub.pinned(_m, vault.configuration(_e)), "paid with no pin");

    // Once the machine moves on, the configuration is good only if pinned.
    standAt(keccak256("elsewhere"));
    vm.expectRevert(NotPinned.selector);
    vault.execute(_e, 1, w(_alice), 2 ether, "", 0, w(_alice), _p[1]);

    vm.expectRevert(UnknownMachine.selector);
    hub.configurationOf(_m + 1);
  }

  /// A call given too little gas fails, and so does its execution: nothing is
  /// written, and it is executed again with more. No gas price is assumed.
  function test_a_call_short_of_gas_is_executed_again () public {
    Target _t = new Target();
    vm.deal(address(vault), 1 ether);
    bytes memory _data = abi.encodeCall(Target.hit, (40));
    bytes32 _from = keccak256("an account in the machine");
    address _owner = makeAddr("owner");
    bytes32[] memory _leaves = new bytes32[](1);
    _leaves[0] = vault.exit(w(address(_t)), 0.5 ether, flatOf(_data), _from, w(_owner));
    (Envelope memory _e, bytes32[32][] memory _p) = holding(_leaves, 1 ether);
    standAt(vault.configuration(_e));

    vm.expectRevert();
    vault.execute{ gas: 300_000 }(_e, 0, w(address(_t)), 0.5 ether, _data, _from, w(_owner), _p[0]);
    assertFalse(vault.paid(0), "a call that failed leaves the exit open");
    assertEq(_t.filled(), 0);

    vault.execute(_e, 0, w(address(_t)), 0.5 ether, _data, _from, w(_owner), _p[0]);
    assertTrue(vault.paid(0));
    assertEq(_t.filled(), 40);
    assertEq(_t.seenOrigin(), _from, "the target is told who in the machine called");
    assertEq(_t.seenValue(), 0.5 ether);
    assertEq(_t.seenData(), _data);
    assertEq(address(_t).balance, 0.5 ether);
    assertEq(vault.origin(), bytes32(0), "no origin outside a call");
  }

  /// A target that refuses: the execution reverts with its own error, and the
  /// exit's owner gives it up.
  function test_a_refused_call_keeps_its_error_and_is_given_up () public {
    Target _t = new Target();
    _t.setRefuse(true);
    vm.deal(address(vault), 1 ether);
    bytes memory _data = abi.encodeCall(Target.hit, (0));
    address _owner = makeAddr("owner");
    bytes32[] memory _leaves = new bytes32[](1);
    _leaves[0] = vault.exit(w(address(_t)), 1 ether, flatOf(_data), 0, w(_owner));
    (Envelope memory _e, bytes32[32][] memory _p) = holding(_leaves, 1 ether);
    standAt(vault.configuration(_e));

    vm.expectRevert(Target.Nope.selector);
    vault.execute(_e, 0, w(address(_t)), 1 ether, _data, 0, w(_owner), _p[0]);
    vm.prank(_owner);
    vault.abandon(_e, 0, w(address(_t)), 1 ether, flatOf(_data), 0, w(_owner), _p[0], _owner);
    assertEq(_owner.balance, 1 ether);
    vm.expectRevert(Paid.selector);
    vault.execute(_e, 0, w(address(_t)), 1 ether, _data, 0, w(_owner), _p[0]);
  }

  /// The vault never calls the hub, which takes its word for a message's
  /// origin and wei, nor itself; data goes only to code. Each such exit is its
  /// owner's to give up. A word wider than an address names the address in its
  /// low twenty bytes.
  function test_the_vault_calls_neither_the_hub_nor_itself () public {
    vm.deal(address(vault), 1 ether);
    address _owner = makeAddr("owner");
    address _account = makeAddr("account");
    bytes memory _post = abi.encodeCall(Hub.post, (vault.machine(), _owner, 1 ether, "ab"));
    bytes memory _data = abi.encodeCall(Target.hit, (0));
    bytes32 _wide = bytes32(uint256(1) << 160 | uint256(uint160(_account)));
    bytes32[] memory _leaves = new bytes32[](4);
    _leaves[0] = vault.exit(w(address(hub)), 0, flatOf(_post), 0, w(_owner));
    _leaves[1] = vault.exit(w(address(vault)), 0, flatOf(""), 0, w(_owner));
    _leaves[2] = vault.exit(w(_account), 0, flatOf(_data), 0, w(_owner));
    _leaves[3] = vault.exit(_wide, 0, flatOf(""), 0, w(_owner));
    (Envelope memory _e, bytes32[32][] memory _p) = holding(_leaves, 1 ether);
    standAt(vault.configuration(_e));

    vm.expectRevert(Forbidden.selector);
    vault.execute(_e, 0, w(address(hub)), 0, _post, 0, w(_owner), _p[0]);
    vm.expectRevert(Forbidden.selector);
    vault.execute(_e, 1, w(address(vault)), 0, "", 0, w(_owner), _p[1]);
    vm.expectRevert(NoTarget.selector);
    vault.execute(_e, 2, w(_account), 0, _data, 0, w(_owner), _p[2]);
    vault.execute(_e, 3, _wide, 0, "", 0, w(_owner), _p[3]);
    assertTrue(vault.paid(3), "the wide word's address was called");
    (, , , uint256 _messages, ) = hub.machines(vault.machine());
    assertEq(_messages, 0, "nothing was posted");

    vm.prank(_owner);
    vault.abandon(_e, 0, w(address(hub)), 0, flatOf(_post), 0, w(_owner), _p[0], _owner);
    assertTrue(vault.paid(0));
  }

  /// A target that executes another exit while it runs: each call is told its
  /// own origin, and the outer one's is back once the inner one is done.
  function test_a_nested_execution_keeps_each_origin () public {
    Target _outer = new Target();
    Target _inner = new Target();
    vm.deal(address(vault), 1 ether);
    bytes memory _data = abi.encodeCall(Target.hit, (1));
    bytes32 _a = keccak256("a");
    bytes32 _b = keccak256("b");
    address _owner = makeAddr("owner");
    bytes32[] memory _leaves = new bytes32[](2);
    _leaves[0] = vault.exit(w(address(_outer)), 0, flatOf(_data), _a, w(_owner));
    _leaves[1] = vault.exit(w(address(_inner)), 0, flatOf(_data), _b, w(_owner));
    (Envelope memory _e, bytes32[32][] memory _p) = holding(_leaves, 1 ether);
    standAt(vault.configuration(_e));
    _outer.setNested(abi.encodeCall(
      MachineVault.execute, (_e, 1, w(address(_inner)), 0, _data, _b, w(_owner), _p[1])
    ));

    vault.execute(_e, 0, w(address(_outer)), 0, _data, _a, w(_owner), _p[0]);
    assertEq(_inner.seenOrigin(), _b);
    assertEq(_outer.seenOrigin(), _a, "the outer call's origin, after the inner one");
    assertTrue(vault.paid(0) && vault.paid(1));
  }
}

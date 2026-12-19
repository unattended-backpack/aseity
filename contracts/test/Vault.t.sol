// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub, NotCreator, UnknownMachine } from "../src/hub/Hub.sol";
import {
  MachineVault, Envelope, NotPinned, NoExit, Paid, NotSent, Reserved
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
    hub.post(_m, address(this), 0, "a", "b");
    vm.expectRevert(UnknownMachine.selector);
    hub.post(_m + 1, address(this), 0, "a", "b");

    address _alice = makeAddr("alice");
    vm.deal(_alice, 1 ether);
    vm.prank(_alice);
    bytes32 _c = vault.post{ value: 0.25 ether }("a", "b");
    assertEq(_c, hub.queued(_alice, 0.25 ether, "a", "b"));
    assertEq(_c, Codec.hash(
      Codec.hash(keccak256(pad("a")), keccak256(pad("b"))),
      Codec.hash(bytes32(uint256(uint160(_alice))), bytes32(uint256(0.25 ether)))
    ), "H(H(flat, flat), H(origin, value))");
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
    vault.post("pcs/cncl", abi.encode(uint256(3)));
    // A first byte string that only starts with the tag is any message.
    vault.post("pcs/cncl!", "");
    bytes32 _c = vault.cancel{ value: 2 }(3);
    vm.stopPrank();
    assertEq(_c, hub.queued(_alice, 2, "pcs/cncl", abi.encode(uint256(3))), "a cancel names its entry in 32 bytes");
    (bytes32 _queued, ) = hub.queue(vault.machine(), 1);
    assertEq(_queued, _c);
  }

  /// `Codec.flat` of a one-byte stream: one chunk, then its length.
  function pad (bytes memory _s) internal pure returns (bytes memory) {
    bytes memory _out = new bytes(272 + 32);
    _out[0] = _s[0];
    _out[272] = bytes1(uint8(_s.length));
    return _out;
  }

  /// The vector `crates/aseity` checks the Rust standard against.
  function test_the_standard_agrees_with_rust () public view {
    address _alice = address(bytes20(hex"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"));
    address _bob = address(bytes20(hex"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"));
    assertEq(
      Codec.hash(
        Codec.hash(bytes32(uint256(0x0101010101010101010101010101010101010101010101010101010101010101)),
          bytes32(uint256(0x0202020202020202020202020202020202020202020202020202020202020202))),
        Codec.hash(bytes32(uint256(uint160(_alice))), bytes32(uint256(1 ether)))
      ),
      0x2b032d8e2421ea16da92bbbacdb40d9e8a4da9b7f4682d7ba11cc3e5b36fe36e,
      "a queued commitment"
    );
    assertEq(
      vault.empty(),
      0x27ae5ba08d7291c96c8cbddcc148bf48a6d68c7974b94356f53754ef6171d757,
      "the empty outbox"
    );
    bytes32[] memory _leaves = new bytes32[](2);
    _leaves[0] = vault.exit(w(_alice), 1);
    _leaves[1] = vault.exit(w(_bob), 2);
    (bytes32 _root, ) = outbox(_leaves, 0);
    assertEq(
      _root,
      0x0f84afb8e7067249d6e27128d2e1e46fafff18ffe20e1d6434966e00f02b319d,
      "an outbox of two exits"
    );
    assertEq(
      vault.configuration(Envelope({
        app: bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222)),
        inbox: bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111)),
        held: 3, outbox: _root, exits: 2,
        escrow: Codec.hash(vault.empty(), 0), posted: vault.POSTED_EMPTY()
      })),
      0x35b2478f2936272e7d629abf3ba21216b56087581168dd3893aa0a81b79faa2d,
      "a configuration"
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

  function test_exits_are_paid_once () public {
    address _alice = makeAddr("alice");
    address _bob = makeAddr("bob");
    Refuser _carol = new Refuser();
    vm.deal(address(vault), 10 ether);

    bytes32[] memory _leaves = new bytes32[](3);
    _leaves[0] = vault.exit(w(_alice), 1 ether);
    _leaves[1] = vault.exit(w(_bob), 2 ether);
    _leaves[2] = vault.exit(w(address(_carol)), 3 ether);
    (bytes32 _root, bytes32[32] memory _path0) = outbox(_leaves, 0);
    (, bytes32[32] memory _path1) = outbox(_leaves, 1);
    (, bytes32[32] memory _path2) = outbox(_leaves, 2);
    Envelope memory _e = Envelope({
      app: APP, inbox: keccak256("inbox"), held: 4 ether, outbox: _root,
      exits: 3, escrow: Codec.hash(vault.empty(), 0), posted: vault.POSTED_EMPTY()
    });

    vm.expectRevert(NotPinned.selector);
    vault.withdraw(_e, 0, w(_alice), 1 ether, _path0, address(0));
    settleAt(vault.configuration(_e));
    // The machine moves on: the pin keeps the configuration good.
    standAt(keccak256("elsewhere"));

    vm.expectRevert(NoExit.selector);
    vault.withdraw(_e, 0, w(_alice), 2 ether, _path0, address(0));
    vm.expectRevert(NoExit.selector);
    vault.withdraw(_e, 1, w(_alice), 1 ether, _path0, address(0));

    // Anyone sends an exit to the account it names.
    vault.withdraw(_e, 0, w(_alice), 1 ether, _path0, address(this));
    assertEq(_alice.balance, 1 ether);
    vm.expectRevert(Paid.selector);
    vault.withdraw(_e, 0, w(_alice), 1 ether, _path0, address(0));

    // The account itself names another.
    address _elsewhere = makeAddr("elsewhere");
    vm.prank(_bob);
    vault.withdraw(_e, 1, w(_bob), 2 ether, _path1, _elsewhere);
    assertEq(_elsewhere.balance, 2 ether);
    assertEq(_bob.balance, 0);

    // An account that takes no ether: sent to it, the exit stays unpaid; it
    // names another and is paid.
    vm.expectRevert(NotSent.selector);
    vault.withdraw(_e, 2, w(address(_carol)), 3 ether, _path2, address(0));
    assertFalse(vault.paid(2));
    _carol.call(address(vault), abi.encodeCall(
      MachineVault.withdraw, (_e, 2, w(address(_carol)), 3 ether, _path2, _elsewhere)
    ));
    assertEq(_elsewhere.balance, 5 ether);
    assertTrue(vault.paid(2));

    // An exit beyond the count is none, even with a path to the root.
    Envelope memory _fewer = _e;
    _fewer.exits = 2;
    settleAt(vault.configuration(_fewer));
    vm.expectRevert(NoExit.selector);
    vault.withdraw(_fewer, 2, w(address(_carol)), 3 ether, _path2, address(0));
  }

  function test_the_configuration_the_machine_stands_at_needs_no_pin () public {
    address _alice = makeAddr("alice");
    vm.deal(address(vault), 10 ether);
    bytes32[] memory _leaves = new bytes32[](2);
    _leaves[0] = vault.exit(w(_alice), 1 ether);
    _leaves[1] = vault.exit(w(_alice), 2 ether);
    (bytes32 _root, bytes32[32] memory _path0) = outbox(_leaves, 0);
    (, bytes32[32] memory _path1) = outbox(_leaves, 1);
    Envelope memory _e = Envelope({
      app: APP, inbox: keccak256("inbox"), held: 3 ether, outbox: _root,
      exits: 2, escrow: Codec.hash(vault.empty(), 0), posted: vault.POSTED_EMPTY()
    });
    uint256 _m = vault.machine();

    standAt(vault.configuration(_e));
    vault.withdraw(_e, 0, w(_alice), 1 ether, _path0, address(0));
    assertEq(_alice.balance, 1 ether);
    assertFalse(hub.pinned(_m, vault.configuration(_e)), "paid with no pin");

    // Once the machine moves on, the configuration is good only if pinned.
    standAt(keccak256("elsewhere"));
    vm.expectRevert(NotPinned.selector);
    vault.withdraw(_e, 1, w(_alice), 2 ether, _path1, address(0));

    vm.expectRevert(UnknownMachine.selector);
    hub.configurationOf(_m + 1);
  }
}

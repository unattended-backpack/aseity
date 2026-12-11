// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "../src/hub/Hub.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Program, Verifier } from "../src/verifier/Verifier.sol";
import { Script } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title HubAddresses
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Where CreateX puts the six stages, the verifier and the hub: for each, its
  CREATE3 salt, the address that salt gives, and the hash of the creation code
  (constructor arguments included) the salt was mined for. A CREATE3 address
  depends on the salt alone, never on the code, and a salt is spent once a
  contract is at its address; so a contract whose creation code changed needs a
  new salt, and the recorded hash is how a stale salt is caught. The verifier's
  creation code holds the stages' addresses and the hub's holds the verifier's
  and the program, so a new stage salt makes the verifier's stale, and a new
  verifier salt or program the hub's. `make salts` mines a new salt with
  `createxcrunch` for each stale one, in order, and writes it here. The salts
  are open, as sacristy's are: anyone may deploy to these addresses, on any
  chain, so a contract already found at one is checked against the code it
  should hold before it is used.

  @custom:date December 9th, 2026.
*/
abstract contract HubAddresses is
  Script {

  /**
    One contract this deployment makes.

    @param name The contract's name.
    @param salt Its CreateX salt.
    @param at The address its salt gives.
    @param mined The hash of the creation code its salt was mined for.
    @param initCode Its creation code, with its constructor arguments.
  */
  struct Deployment {
    string name;
    bytes32 salt;
    address at;
    bytes32 mined;
    bytes initCode;
  }

  /// CreateX, at the same address on every chain it is on.
  address internal constant CREATEX =
    0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;

  /// StageBus's salt, written by `make salts`.
  bytes32 internal constant BUS_SALT =
    0xe6ec4c8b887916008f191c000000000000000000000000000000000000000000;

  /// The address StageBus's salt gives.
  address internal constant BUS = 0x00000000EBbac3Bdaef4c4620A6414A376a7c951;

  /// The hash of the creation code StageBus's salt was mined for.
  bytes32 internal constant BUS_MINED =
    0x487c27fda5beca6bfd375edf37be0ef565d86cd04627f17af6bb1dc03160bfe2;

  /// StageTables's salt, written by `make salts`.
  bytes32 internal constant TABLES_SALT =
    0x37196a6e7b4e1101b2cd19000000000000000000000000000000000000000000;

  /// The address StageTables's salt gives.
  address internal constant TABLES = 0x000000001EF440024823A3Bf0dd4ED0A0181c3D7;

  /// The hash of the creation code StageTables's salt was mined for.
  bytes32 internal constant TABLES_MINED =
    0x0f3a7d37801b62d035b13c5df9b2d2c5cfe834c971e4fbd5f34019a27492316c;

  /// StageKeccak's salt, written by `make salts`.
  bytes32 internal constant KECCAK_SALT =
    0x15e2754c5163ba0176f9ea000000000000000000000000000000000000000000;

  /// The address StageKeccak's salt gives.
  address internal constant KECCAK = 0x00000000891eE2959491d1d3e4eFa0D947C72f4E;

  /// The hash of the creation code StageKeccak's salt was mined for.
  bytes32 internal constant KECCAK_MINED =
    0x2100d6d3eb709198df4ae84d5ef1587d0d412b84b85f0b4d9b50657635e6d4ea;

  /// StageRing's salt, written by `make salts`.
  bytes32 internal constant RING_SALT =
    0x88c8c7c4b98e2e03f15737000000000000000000000000000000000000000000;

  /// The address StageRing's salt gives.
  address internal constant RING = 0x00000000d532cDe538A763ef660CB8F6178cCbE6;

  /// The hash of the creation code StageRing's salt was mined for.
  bytes32 internal constant RING_MINED =
    0x00d8a5ce7b06254bb3b7472177f536da0f94765ad68d0bfc24c32f3cfcff16d9;

  /// StageWhir's salt, written by `make salts`.
  bytes32 internal constant WHIR_SALT =
    0x8208f4efdde2ea039f5678000000000000000000000000000000000000000000;

  /// The address StageWhir's salt gives.
  address internal constant WHIR = 0x00000000ae48F944bA5aA2C13bc483cE59617638;

  /// The hash of the creation code StageWhir's salt was mined for.
  bytes32 internal constant WHIR_MINED =
    0x783a144a22db748fd499e360c6fdad92e7edb591df362ef4ffd7faf3b14c0f09;

  /// StageEnd's salt, written by `make salts`.
  bytes32 internal constant END_SALT =
    0xc15f6d6d025089034473f0000000000000000000000000000000000000000000;

  /// The address StageEnd's salt gives.
  address internal constant END = 0x00000000F698EDb5bfD5dd1b7F6f8887C104Eb81;

  /// The hash of the creation code StageEnd's salt was mined for.
  bytes32 internal constant END_MINED =
    0x13544c1586301128ae33de5b3026b1af6574e704e071544ca7377e6259b5749c;

  /// The verifier's salt, written by `make salts`.
  bytes32 internal constant VERIFIER_SALT =
    0x2eab9c593eae600215ef1b000000000000000000000000000000000000000000;

  /// The address the verifier's salt gives.
  address internal constant VERIFIER =
    0x0000000070cD7cBf85Ff6729CE0F53035748337A;

  /// The hash of the creation code the verifier's salt was mined for.
  bytes32 internal constant VERIFIER_MINED =
    0xe13db393fb8fc423d0c904a64f57682761f431c891bc7d18163e43c70f4256d3;

  /// The hub's salt, written by `make salts`.
  bytes32 internal constant HUB_SALT =
    0x95118954960bc4018f4eed000000000000000000000000000000000000000000;

  /// The address the hub's salt gives.
  address internal constant HUB = 0x00000000e73482d07F67250F5C47Ef4E9312E6be;

  /// The hash of the creation code the hub's salt was mined for.
  bytes32 internal constant HUB_MINED =
    0xa1c09419e26663221977b58d697abb7ff887ea75af5a7dfa0fe552c7b53532fc;

  /**
    The program commitment the hub pins, as `hubsettle deployment` prints it
    into the environment.

    @return _ The program commitment.
  */
  function program () internal view returns (Program memory) {
    return Program({
      iv: vm.envBytes32("PROGRAM_IV"),
      logBytecode: vm.envUint("PROGRAM_LOG_BYTECODE"),
      root: vm.envBytes32("PROGRAM_ROOT"),
      logInvRate: vm.envUint("PROGRAM_LOG_INV_RATE")
    });
  }

  /**
    A contract's creation code, from its artifact in `out`: the build of the
    contract itself, which salts are mined for and which is deployed. A copy
    embedded with `type(X).creationCode` is compiled again inside each
    script's own compilation, and how forge groups that compilation can change
    its bytes from one build to the next; the artifact's do not change.

    @param _name The contract's name, which is also its file's.

    @return _ Its creation code.
  */
  function code (
    string memory _name
  ) internal view returns (bytes memory) {
    return vm.getCode(string.concat(_name, ".sol:", _name));
  }

  /**
    The eight contracts, in the order they are deployed and mined: the six
    stages, the verifier, the hub.

    @param _program The program commitment the hub pins.

    @return _ The eight deployments.
  */
  function deployments (
    Program memory _program
  ) internal view returns (Deployment[8] memory) {
    return [Deployment(
      "StageBus", BUS_SALT, BUS, BUS_MINED, code("StageBus")
    ),
    Deployment(
      "StageTables", TABLES_SALT, TABLES, TABLES_MINED,
      code("StageTables")
    ),
    Deployment(
      "StageKeccak", KECCAK_SALT, KECCAK, KECCAK_MINED,
      code("StageKeccak")
    ),
    Deployment(
      "StageRing", RING_SALT, RING, RING_MINED, code("StageRing")
    ),
    Deployment(
      "StageWhir", WHIR_SALT, WHIR, WHIR_MINED, code("StageWhir")
    ),
    Deployment(
      "StageEnd", END_SALT, END, END_MINED, code("StageEnd")
    ),
    Deployment(
      "Verifier", VERIFIER_SALT, VERIFIER, VERIFIER_MINED,
      abi.encodePacked(
        code("Verifier"),
        abi.encode(BUS, TABLES, KECCAK, RING, WHIR, END)
      )
    ),
    Deployment(
      "Hub", HUB_SALT, HUB, HUB_MINED,
      abi.encodePacked(code("Hub"), abi.encode(VERIFIER, _program))
    )];
  }
}


// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { FakeVerifier } from "../test/fakes/FakeVerifier.sol";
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
  CREATE3 salt and the address that salt gives. A CREATE3 address depends on
  the salt alone, never on the code. `make salts` mines new salts with
  `createxcrunch` and writes them here. The salts are open, as sacristy's are:
  anyone may deploy to these addresses, on any chain, so a contract already
  found at one is checked against the code it should hold before it is used.

  @custom:date December 9th, 2026.
*/
abstract contract HubAddresses is
  Script {

  /**
    One contract this deployment makes.

    @param name The contract's name.
    @param salt Its CreateX salt.
    @param at The address its salt gives.
    @param initCode Its creation code, with its constructor arguments.
  */
  struct Deployment {
    string name;
    bytes32 salt;
    address at;
    bytes initCode;
  }

  /// CreateX, at the same address on every chain it is on.
  address internal constant CREATEX =
    0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;

  /// StageBus's salt, written by `make salts`.
  bytes32 internal constant BUS_SALT =
    0xe41c98a5cd974c02e405ae000000000000000000000000000000000000000000;

  /// The address StageBus's salt gives.
  address internal constant BUS = 0x00000000aEE6b231dC1cA9b766d2123952782955;


  /// StageTables's salt, written by `make salts`.
  bytes32 internal constant TABLES_SALT =
    0xe71fc734d19861002aa234000000000000000000000000000000000000000000;

  /// The address StageTables's salt gives.
  address internal constant TABLES = 0x00000000a8D5E1FA888C6b149394e24Fd045cDdf;


  /// StageKeccak's salt, written by `make salts`.
  bytes32 internal constant KECCAK_SALT =
    0xa3ba5e4e9e857a03609534000000000000000000000000000000000000000000;

  /// The address StageKeccak's salt gives.
  address internal constant KECCAK = 0x00000000916014dccE25854CdC152aD4691A4B64;


  /// StageRing's salt, written by `make salts`.
  bytes32 internal constant RING_SALT =
    0xd0e00e0c31d25f00717156000000000000000000000000000000000000000000;

  /// The address StageRing's salt gives.
  address internal constant RING = 0x000000000E5523A3f7D21654aD73395D58Ce90A2;


  /// StageWhir's salt, written by `make salts`.
  bytes32 internal constant WHIR_SALT =
    0x967130bcd8d42300a8f715000000000000000000000000000000000000000000;

  /// The address StageWhir's salt gives.
  address internal constant WHIR = 0x00000000F1036e4831aF819DB36abaF37733aD1c;


  /// StageEnd's salt, written by `make salts`.
  bytes32 internal constant END_SALT =
    0x94d558c1fd108501bc07e7000000000000000000000000000000000000000000;

  /// The address StageEnd's salt gives.
  address internal constant END = 0x00000000E58518EcDE5884e97344486FbFEEaaBC;


  /// The verifier's salt, written by `make salts`.
  bytes32 internal constant VERIFIER_SALT =
    0xcbc4cbfb1e4c4e01716686000000000000000000000000000000000000000000;

  /// The address the verifier's salt gives.
  address internal constant VERIFIER =
    0x00000000bc706340786E4ce48192C173A6838a50;


  /// The hub's salt, written by `make salts`.
  bytes32 internal constant HUB_SALT =
    0x03506d0e208e5d034187bd000000000000000000000000000000000000000000;

  /// The address the hub's salt gives.
  address internal constant HUB = 0x000000008fDA0205633d4363C9430FFd398357a6;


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
    contract itself. A copy embedded with `type(X).creationCode` is compiled
    again inside each script's own compilation, and can differ from it.

    @param _name The contract's name, which is also its file's.

    @return _ Its creation code.
  */
  function code (
    string memory _name
  ) internal view returns (bytes memory) {
    return vm.getCode(string.concat(_name, ".sol:", _name));
  }

  /**
    The eight contracts, in the order they are deployed: the six
    stages, the verifier, the hub.

    @param _program The program commitment the hub pins.

    @return _ The eight deployments.
  */
  function deployments (
    Program memory _program
  ) internal view returns (Deployment[8] memory) {
    return [Deployment(
      "StageBus", BUS_SALT, BUS, code("StageBus")
    ),
    Deployment(
      "StageTables", TABLES_SALT, TABLES,
      code("StageTables")
    ),
    Deployment(
      "StageKeccak", KECCAK_SALT, KECCAK,
      code("StageKeccak")
    ),
    Deployment(
      "StageRing", RING_SALT, RING, code("StageRing")
    ),
    Deployment(
      "StageWhir", WHIR_SALT, WHIR, code("StageWhir")
    ),
    Deployment(
      "StageEnd", END_SALT, END, code("StageEnd")
    ),
    Deployment(
      "Verifier", VERIFIER_SALT, VERIFIER,
      vm.envOr("FAKE_PROOFS", uint256(0)) == 1
        ? code("FakeVerifier")
        : abi.encodePacked(
          code("Verifier"),
          abi.encode(BUS, TABLES, KECCAK, RING, WHIR, END)
        )
    ),
    Deployment(
      "Hub", HUB_SALT, HUB,
      abi.encodePacked(code("Hub"), abi.encode(VERIFIER, _program))
    )];
  }
}


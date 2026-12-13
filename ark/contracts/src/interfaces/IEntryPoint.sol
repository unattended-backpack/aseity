// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity 0.8.39;

/**
  An ERC-4337 user operation as EntryPoint versions 0.7 through 0.9 take it.

  @param sender The account.
  @param nonce The account's nonce: a 192-bit key, then a 64-bit sequence.
  @param initCode The factory and its calldata, for an account not yet deployed.
  @param callData The call the EntryPoint makes on the account.
  @param accountGasLimits The verification gas limit, then the call gas limit,
    128 bits each.
  @param preVerificationGas The gas paid for what the EntryPoint cannot meter.
  @param gasFees The maximum priority fee, then the maximum fee, 128 bits each.
  @param paymasterAndData The paymaster and its data, if any.
  @param signature The account's signature of the operation's hash.
*/
struct PackedUserOperation {
  address sender;
  uint256 nonce;
  bytes initCode;
  bytes callData;
  bytes32 accountGasLimits;
  uint256 preVerificationGas;
  bytes32 gasFees;
  bytes paymasterAndData;
  bytes signature;
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title ERC-4337 Account
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The one function the EntryPoint calls to validate a user operation.

  @custom:date December 10th, 2026.
*/
interface IAccount {

  /**
    Validate a user operation and pay the EntryPoint what it is missing.

    @param _userOp The operation.
    @param _userOpHash The operation's hash, which commits to the EntryPoint and
      the chain.
    @param _missingAccountFunds What the account owes the EntryPoint up front.

    @return _ Zero for a valid signature, one for an invalid one.
  */
  function validateUserOp (
    PackedUserOperation calldata _userOp,
    bytes32 _userOpHash,
    uint256 _missingAccountFunds
  ) external returns (uint256);
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title ERC-4337 EntryPoint
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The part of the EntryPoint that the account, its tests, and its scripts use.

  @custom:date December 10th, 2026.
*/
interface IEntryPoint {

  /**
    Validate and execute a batch of user operations.

    @param _ops The operations.
    @param _beneficiary The address that receives the operations' fees.
  */
  function handleOps (
    PackedUserOperation[] calldata _ops,
    address payable _beneficiary
  ) external;

  /**
    The hash an account signs.

    @param _userOp The operation.

    @return _ Its hash.
  */
  function getUserOpHash (
    PackedUserOperation calldata _userOp
  ) external view returns (bytes32);

  /**
    An account's next nonce under a key.

    @param _sender The account.
    @param _key The nonce key.

    @return _ The next nonce.
  */
  function getNonce (
    address _sender,
    uint192 _key
  ) external view returns (uint256);

  /**
    Add to an account's deposit.

    @param _account The account.
  */
  function depositTo (
    address _account
  ) external payable;

  /**
    An account's deposit.

    @param _account The account.

    @return _ Its deposit.
  */
  function balanceOf (
    address _account
  ) external view returns (uint256);
}


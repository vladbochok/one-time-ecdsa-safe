// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.21;

import {Safe} from "@safe-global/safe-smart-account/contracts/Safe.sol";
import {Enum} from "@safe-global/safe-smart-account/contracts/libraries/Enum.sol";
import {MultiSend} from "@safe-global/safe-smart-account/contracts/libraries/MultiSend.sol";
import {SignMessageLib} from "@safe-global/safe-smart-account/contracts/libraries/SignMessageLib.sol";
import {OneTimeSignerFallbackHandler} from "../../src/OneTimeSignerFallbackHandler.sol";
import {OneTimeSignerGuard} from "../../src/OneTimeSignerGuard.sol";
import {OneTimeSignerSetup} from "../../src/OneTimeSignerSetup.sol";
import {OneTimeSignerVault} from "../../src/OneTimeSignerVault.sol";
import {Migration} from "../../script/utils/Migration.sol";
import {KeyPool, OneTimeSigner, OneTimeSignerTestBase, SafeSignature, SafeTx} from "../utils/OneTimeSignerTestBase.sol";

struct Call {
    address target;
    uint256 value;
    bytes data;
}

struct UpgradeProposal {
    Call[] calls;
    address executor;
    bytes32 salt;
}

interface ISecurityCouncil {
    function members(uint256 index) external view returns (address);
    function softFreezeNonce() external view returns (uint256);
    function softFreeze(uint256 validUntil, address[] calldata signers, bytes[] calldata signatures) external;
}

interface IEmergencyUpgradeBoard {
    function executeEmergencyUpgrade(Call[] calldata calls, bytes32 salt, bytes calldata scSignatures, bytes calldata zkfSignatures)
        external;
}

interface IProtocolUpgradeHandler {
    function protocolFrozenUntil() external view returns (uint256);
    function upgradeState(bytes32 id) external view returns (uint8);
}

interface IChainAdmin {
    function setUpgradeTimestamp(uint256 protocolVersion, uint256 upgradeTimestamp) external;
    function protocolVersionToUpgradeTimestamp(uint256 protocolVersion) external view returns (uint256);
}

/**
 * @dev Migrates every L1 governance Safe on a mainnet fork, then drives the real Security Council, Emergency Upgrade Board and
 *      Era Chain Admin with one-time keys. Real owners approve each migration with `approveHash`, as they would sign it.
 *      Needs MAINNET_RPC (an archive node, for the pinned block); skipped without it.
 */
contract GovernanceForkTest is OneTimeSignerTestBase {
    uint256 internal constant FORK_BLOCK = 26_556_705;
    uint256 internal constant POOL_SIZE = 16;
    uint8 internal constant UPGRADE_STATE_DONE = 6;

    // Canonical Safe 1.5.0 deployments on Ethereum.
    address internal constant SAFE_MIGRATION = 0x6439e7ABD8Bb915A5263094784C5CF561c4172AC;
    address internal constant MULTI_SEND = 0x218543288004CD07832472D464648173c77D7eB7;
    address internal constant SIGN_MESSAGE_LIB = 0x4FfeF8222648872B3dE295Ba1e49110E61f5b5aa;
    address internal constant SAFE_1_3_0 = 0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552;
    address internal constant SAFE_1_5_0 = 0xFf51A5898e281Db6DfC7855790607438dF2ca44b;

    ISecurityCouncil internal constant SECURITY_COUNCIL = ISecurityCouncil(0x29D2e773A31C07D375c50F0110422832bd044d08);
    IEmergencyUpgradeBoard internal constant EMERGENCY_UPGRADE_BOARD = IEmergencyUpgradeBoard(0x3DBD9c38cc4A0D380fE9E32ACE0D2b147aD29FF1);
    IProtocolUpgradeHandler internal constant PROTOCOL_UPGRADE_HANDLER =
        IProtocolUpgradeHandler(0xE30Dca3047B37dc7d88849dE4A4Dc07937ad5Ab3);
    Safe internal constant ZK_FOUNDATION = Safe(payable(0xbC1653bd3829dfEc575AfC3816D4899cd103B51c));
    Safe internal constant CHAIN_ADMIN_OWNER = Safe(payable(0x4e4943346848c4867F81dFb37c4cA9C5715A7828));
    IChainAdmin internal constant ERA_CHAIN_ADMIN = IChainAdmin(0x2cf3bD6a9056b39999F3883955E183F655345063);

    uint256 internal constant COUNCIL_SIZE = 8;

    mapping(address safe => uint256) internal thresholdBefore;
    mapping(address safe => uint256) internal ownerCountBefore;

    function setUp() public override {
        string memory rpc = vm.envOr("MAINNET_RPC", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc, FORK_BLOCK);

        guard = new OneTimeSignerGuard();
        handler = new OneTimeSignerFallbackHandler();
        setupHelper = new OneTimeSignerSetup(guard, handler);
        multiSend = MultiSend(MULTI_SEND);
        signMessageLib = SignMessageLib(SIGN_MESSAGE_LIB);

        Safe[] memory safes = governanceSafes();
        for (uint256 i = 0; i < safes.length; ++i) {
            migrateLive(safes[i]);
        }
    }

    // --- Fixtures ---

    function councilMember(uint256 index) internal view returns (Safe) {
        return Safe(payable(SECURITY_COUNCIL.members(index)));
    }

    function governanceSafes() internal view returns (Safe[] memory safes) {
        safes = new Safe[](COUNCIL_SIZE + 2);
        for (uint256 i = 0; i < COUNCIL_SIZE; ++i) {
            safes[i] = councilMember(i);
        }
        safes[COUNCIL_SIZE] = ZK_FOUNDATION;
        safes[COUNCIL_SIZE + 1] = CHAIN_ADMIN_OWNER;
    }

    /// @dev Stands in for the pool that owner `index` of `safe` derives on their hardware wallet.
    function poolOf(Safe safe, uint256 index) internal pure returns (KeyPool memory) {
        return newPool(string.concat(vm.toString(address(safe)), "/", vm.toString(index)), POOL_SIZE);
    }

    function signerOf(Safe safe, uint256 index) internal view returns (OneTimeSigner memory signer) {
        signer.pool = poolOf(safe, index);
        signer.vault = vaultOf(safe, signer.pool);
    }

    function singletonOf(Safe safe) internal view returns (address) {
        return address(uint160(uint256(vm.load(address(safe), bytes32(0)))));
    }

    // --- Migration, as the ceremony runs it ---

    /// @dev Creates a vault per owner, then the current owners approve and execute the one migration transaction.
    function migrateLive(Safe safe) internal {
        address[] memory current = safe.getOwners();
        uint256 threshold = safe.getThreshold();
        thresholdBefore[address(safe)] = threshold;
        ownerCountBefore[address(safe)] = current.length;

        address[] memory vaults = new address[](current.length);
        for (uint256 i = 0; i < current.length; ++i) {
            vaults[i] = address(guard.createVault(address(safe), root(poolOf(safe, i))));
        }
        address safeMigration = singletonOf(safe) == SAFE_1_3_0 ? SAFE_MIGRATION : address(0);
        bytes memory batch = Migration.transactions(address(safe), safeMigration, setupHelper, current, vaults);
        SafeTx memory migration =
            SafeTx(MULTI_SEND, 0, abi.encodeCall(MultiSend.multiSend, (batch)), Enum.Operation.DelegateCall, safe.nonce());
        bytes32 hash = hashOf(safe, migration);

        SafeSignature[] memory approvals = new SafeSignature[](threshold);
        for (uint256 i = 0; i < threshold; ++i) {
            vm.prank(current[i]);
            safe.approveHash(hash);
            approvals[i] = SafeSignature(current[i], abi.encodePacked(uint256(uint160(current[i])), uint256(0), uint8(1)), false);
        }
        exec(safe, migration, approvals);
    }

    // --- One-time signing ---

    /// @dev Executes `safeTx` with key `keyIndex` of the first `threshold` signers of `safe`.
    function execWithOneTimeKeys(Safe safe, SafeTx memory safeTx, uint256 keyIndex) internal {
        bytes32 hash = hashOf(safe, safeTx);
        SafeSignature[] memory signatures = new SafeSignature[](safe.getThreshold());
        for (uint256 i = 0; i < signatures.length; ++i) {
            signatures[i] = signWithKey(signerOf(safe, i), keyIndex, hash);
        }
        exec(safe, safeTx, signatures);
    }

    /// @dev What replaces an off-chain EIP-1271 approval: the Safe marks `digest` as signed in a transaction the guard sees.
    function approveOnChain(Safe safe, bytes32 digest, uint256 keyIndex) internal {
        bytes memory signMessage = abi.encodeCall(SignMessageLib.signMessage, (abi.encode(digest)));
        execWithOneTimeKeys(safe, SafeTx(SIGN_MESSAGE_LIB, 0, signMessage, Enum.Operation.DelegateCall, safe.nonce()), keyIndex);
    }

    function typedDataHash(string memory name, address verifyingContract, bytes32 structHash) internal view returns (bytes32) {
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256("1"),
                block.chainid,
                verifyingContract
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    function softFreezeDigest(uint256 validUntil) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(keccak256("SoftFreeze(uint256 nonce,uint256 validUntil)"), SECURITY_COUNCIL.softFreezeNonce(), validUntil)
        );
        return typedDataHash("SecurityCouncil", address(SECURITY_COUNCIL), structHash);
    }

    function firstMembers(uint256 count) internal view returns (address[] memory signers, bytes[] memory onChain) {
        signers = new address[](count);
        onChain = new bytes[](count);
        for (uint256 i = 0; i < count; ++i) {
            signers[i] = address(councilMember(i));
        }
    }

    // --- Tests ---

    function test_migration_MovesEveryGovernanceSafeToVaults() public view {
        Safe[] memory safes = governanceSafes();
        for (uint256 s = 0; s < safes.length; ++s) {
            Safe safe = safes[s];
            assertEq(singletonOf(safe), SAFE_1_5_0, "Safe 1.5.0");
            assertEq(safe.getThreshold(), thresholdBefore[address(safe)], "threshold kept");
            address[] memory owners = safe.getOwners();
            assertEq(owners.length, ownerCountBefore[address(safe)], "one vault per owner");
            for (uint256 i = 0; i < owners.length; ++i) {
                assertTrue(guard.isVault(owners[i]), "owner is a vault");
                assertEq(OneTimeSignerVault(owners[i]).SAFE(), address(safe), "vault bound to this Safe");
            }
            assertEq(readSlot(safe, GUARD_STORAGE_SLOT), address(guard));
            assertEq(readSlot(safe, MODULE_GUARD_STORAGE_SLOT), address(guard));
            assertEq(readSlot(safe, FALLBACK_HANDLER_STORAGE_SLOT), address(handler));
            (address[] memory modules,) = safe.getModulesPaginated(SENTINEL_MODULES, 1);
            assertEq(modules.length, 0, "no modules");
        }
    }

    function test_securityCouncil_SoftFreezesWithOnChainApprovals() public {
        uint256 validUntil = block.timestamp + 1 days;
        bytes32 digest = softFreezeDigest(validUntil);
        (address[] memory signers, bytes[] memory signatures) = firstMembers(3);
        for (uint256 i = 0; i < signers.length; ++i) {
            approveOnChain(Safe(payable(signers[i])), digest, 0);
        }

        SECURITY_COUNCIL.softFreeze(validUntil, signers, signatures);
        assertEq(PROTOCOL_UPGRADE_HANDLER.protocolFrozenUntil(), block.timestamp + 12 hours);
    }

    function test_securityCouncil_RejectsOffChainApprovals() public {
        uint256 validUntil = block.timestamp + 1 days;
        bytes32 digest = softFreezeDigest(validUntil);
        (address[] memory signers, bytes[] memory signatures) = firstMembers(3);
        // Today's flow: member owners sign off-chain and the Safe checks them in a view call, which can't burn keys.
        for (uint256 i = 0; i < signers.length; ++i) {
            Safe member = Safe(payable(signers[i]));
            bytes32 messageHash = handler.getMessageHashForSafe(member, abi.encode(digest));
            SafeSignature[] memory ownerSignatures = new SafeSignature[](member.getThreshold());
            for (uint256 k = 0; k < ownerSignatures.length; ++k) {
                ownerSignatures[k] = signWithKey(signerOf(member, k), 0, messageHash);
            }
            signatures[i] = encodeSignatures(ownerSignatures);
            // Valid owner signatures, refused only because they were not approved on-chain.
            member.checkSignatures(address(0), messageHash, signatures[i]);
            vm.expectRevert(bytes("Only on-chain signed messages are supported"));
            OneTimeSignerFallbackHandler(address(member)).isValidSignature(digest, signatures[i]);
        }

        vm.expectRevert(bytes("Signature verification failed"));
        SECURITY_COUNCIL.softFreeze(validUntil, signers, signatures);
    }

    function test_emergencyUpgradeBoard_ExecutesWithCouncilAndFoundationOnChainApprovals() public {
        Call[] memory calls = new Call[](0);
        bytes32 salt = keccak256("one-time keys drill");
        bytes32 id = keccak256(abi.encode(UpgradeProposal(calls, address(EMERGENCY_UPGRADE_BOARD), salt)));
        bytes32 councilDigest = typedDataHash(
            "EmergencyUpgradeBoard",
            address(EMERGENCY_UPGRADE_BOARD),
            keccak256(abi.encode(keccak256("ExecuteEmergencyUpgradeSecurityCouncil(bytes32 id)"), id))
        );
        bytes32 foundationDigest = typedDataHash(
            "EmergencyUpgradeBoard",
            address(EMERGENCY_UPGRADE_BOARD),
            keccak256(abi.encode(keccak256("ExecuteEmergencyUpgradeZKFoundation(bytes32 id)"), id))
        );

        // 6 of 8 Council members and the Foundation, each in one Safe transaction with fresh keys.
        (address[] memory signers, bytes[] memory signatures) = firstMembers(6);
        for (uint256 i = 0; i < signers.length; ++i) {
            approveOnChain(Safe(payable(signers[i])), councilDigest, 0);
        }
        approveOnChain(ZK_FOUNDATION, foundationDigest, 0);

        EMERGENCY_UPGRADE_BOARD.executeEmergencyUpgrade(calls, salt, abi.encode(signers, signatures), "");
        assertEq(PROTOCOL_UPGRADE_HANDLER.upgradeState(id), UPGRADE_STATE_DONE);
    }

    function test_chainAdminOwner_ActsWithOneTimeKeysOnlyOnce() public {
        bytes memory setTimestamp = abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000));
        execWithOneTimeKeys(CHAIN_ADMIN_OWNER, callTx(CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), 0, setTimestamp), 0);
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_800_000_000);
        for (uint256 i = 0; i < CHAIN_ADMIN_OWNER.getThreshold(); ++i) {
            assertTrue(guard.isKeyUsed(address(CHAIN_ADMIN_OWNER), signerOf(CHAIN_ADMIN_OWNER, i).pool.keys[0]));
        }

        // The same keys can't sign again, even for another transaction.
        SafeTx memory next = callTx(CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), 0, setTimestamp);
        bytes32 nextHash = hashOf(CHAIN_ADMIN_OWNER, next);
        SafeSignature[] memory reused = new SafeSignature[](CHAIN_ADMIN_OWNER.getThreshold());
        for (uint256 i = 0; i < reused.length; ++i) {
            reused[i] = signWithKey(signerOf(CHAIN_ADMIN_OWNER, i), 0, nextHash);
        }
        vm.expectRevert(bytes("Key already used"));
        exec(CHAIN_ADMIN_OWNER, next, reused);

        execWithOneTimeKeys(CHAIN_ADMIN_OWNER, next, 1);
    }
}

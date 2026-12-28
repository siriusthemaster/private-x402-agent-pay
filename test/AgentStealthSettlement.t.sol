// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AgentStealthSettlement} from "../contracts/AgentStealthSettlement.sol";
import {MockERC20, RejectEther} from "./MockERC20.sol";

contract AgentStealthSettlementTest is Test {
    AgentStealthSettlement internal settlement;
    MockERC20 internal usd;

    uint256 internal stealthPk = 0xA11CE;
    address internal stealth;
    address internal agent = address(0xA6E47);
    address internal treasury = address(0x7EA);
    address internal sponsor = address(0x5B0);
    address internal stranger = address(0xBAD);

    bytes internal announcementPubKey = abi.encodePacked(bytes1(0x02), bytes32(uint256(0x1234)));
    bytes internal metadata = hex"a7";
    bytes32 internal requestId = keccak256("request-1");

    event Announcement(
        uint256 indexed schemeId, address indexed stealthAddress, address indexed caller, bytes announcementPubKey, bytes metadata
    );
    event StealthPayment(
        address indexed stealthAddress, address indexed asset, address indexed payer, uint256 amount, bytes32 requestId
    );

    function setUp() public {
        settlement = new AgentStealthSettlement();
        usd = new MockERC20();
        stealth = vm.addr(stealthPk);
        usd.mint(agent, 1_000_000e6);
        vm.prank(agent);
        usd.approve(address(settlement), type(uint256).max);
        vm.deal(agent, 100 ether);
    }

    function _delegate() internal {
        vm.etch(stealth, abi.encodePacked(hex"ef0100", bytes20(address(settlement))));
    }

    function _auth(address asset, uint256 amount, uint256 fee, uint256 maxFee, uint256 nonce)
        internal
        view
        returns (AgentStealthSettlement.SweepAuthorization memory)
    {
        return AgentStealthSettlement.SweepAuthorization({
            stealth: stealth,
            asset: asset,
            treasury: treasury,
            sponsor: sponsor,
            amount: amount,
            fee: fee,
            maxFee: maxFee,
            nonce: nonce,
            deadline: block.timestamp + 1 hours
        });
    }

    function _sign(uint256 pk, AgentStealthSettlement.SweepAuthorization memory a) internal view returns (bytes memory) {
        bytes32 d = settlement.sweepDigest(a);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    function _payUsd(uint256 amount) internal {
        vm.prank(agent);
        settlement.payERC20(address(usd), stealth, amount, announcementPubKey, metadata, requestId);
    }

    // ------------------------------------------------------------ payment

    function test_AtomicNativePaymentAndAnnouncement() public {
        vm.expectEmit(true, true, true, true, address(settlement));
        emit Announcement(1, stealth, address(settlement), announcementPubKey, metadata);
        vm.expectEmit(true, true, true, true, address(settlement));
        emit StealthPayment(stealth, address(0), agent, 1 ether, requestId);
        vm.prank(agent);
        settlement.payNative{value: 1 ether}(stealth, announcementPubKey, metadata, requestId);
        assertEq(stealth.balance, 1 ether);
        assertEq(address(settlement).balance, 0);
    }

    function test_AtomicERC20PaymentAndAnnouncement() public {
        vm.expectEmit(true, true, true, true, address(settlement));
        emit Announcement(1, stealth, address(settlement), announcementPubKey, metadata);
        vm.expectEmit(true, true, true, true, address(settlement));
        emit StealthPayment(stealth, address(usd), agent, 25e6, requestId);
        _payUsd(25e6);
        assertEq(usd.balanceOf(stealth), 25e6);
        assertEq(usd.balanceOf(address(settlement)), 0);
    }

    function test_FailedTransferLeavesNoAnnouncement() public {
        vm.prank(agent);
        usd.approve(address(settlement), 0);
        vm.recordLogs();
        vm.prank(agent);
        vm.expectRevert(AgentStealthSettlement.TransferFailed.selector);
        settlement.payERC20(address(usd), stealth, 1e6, announcementPubKey, metadata, requestId);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function test_RejectsZeroAmountAndBadAnnouncementKey() public {
        vm.prank(agent);
        vm.expectRevert(AgentStealthSettlement.ZeroAmount.selector);
        settlement.payNative{value: 0}(stealth, announcementPubKey, metadata, requestId);

        vm.prank(agent);
        vm.expectRevert(AgentStealthSettlement.InvalidAnnouncementKey.selector);
        settlement.payNative{value: 1}(stealth, hex"04", metadata, requestId);

        vm.prank(agent);
        vm.expectRevert(AgentStealthSettlement.InvalidStealthAddress.selector);
        settlement.payNative{value: 1}(address(0), announcementPubKey, metadata, requestId);
    }

    // ------------------------------------------------------------ sweep

    function test_GaslessERC20SweepToTreasury() public {
        _payUsd(100e6);
        _delegate();
        assertEq(stealth.balance, 0, "stealth holds no ETH for gas");

        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);

        assertEq(usd.balanceOf(treasury), 99e6);
        assertEq(usd.balanceOf(sponsor), 1e6);
        assertEq(usd.balanceOf(stealth), 0);
        assertEq(AgentStealthSettlement(payable(stealth)).sweepNonce(), 1);
    }

    function test_GaslessNativeSweepToTreasury() public {
        vm.prank(agent);
        settlement.payNative{value: 2 ether}(stealth, announcementPubKey, metadata, requestId);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(0), 2 ether, 0.001 ether, 0.01 ether, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        assertEq(treasury.balance, 1.999 ether);
        assertEq(sponsor.balance, 0.001 ether);
        assertEq(stealth.balance, 0);
    }

    function test_ReplayReverts() public {
        _payUsd(100e6);
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.BadNonce.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
    }

    function test_FeeCapReverts() public {
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 3e6, 2e6, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.FeeAboveCap.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        assertEq(usd.balanceOf(stealth), 100e6);
    }

    function test_SponsorCannotRaiseFee() public {
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        bytes memory sig = _sign(stealthPk, a);
        a.fee = 2e6;
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.BadSignature.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
    }

    function test_WrongSignerReverts() public {
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        bytes memory sig = _sign(0xB0B, a);
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.BadSignature.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
    }

    function test_ForeignSponsorReverts() public {
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(stranger);
        vm.expectRevert(AgentStealthSettlement.BadSponsor.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
    }

    function test_ExpiredAuthorizationReverts() public {
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.warp(a.deadline + 1);
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.Expired.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
    }

    function test_UndelegatedImplementationRejectsSweep() public {
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 1, 0, 0, 0);
        a.stealth = address(settlement);
        a.sponsor = address(this);
        bytes memory sig = _sign(stealthPk, a);
        vm.expectRevert(AgentStealthSettlement.NotDelegated.selector);
        settlement.sweep7702(a, sig);
    }

    function test_SweepForOtherStealthReverts() public {
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        a.stealth = address(0x1234);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.WrongStealth.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
    }

    function testFuzz_FeeCapAndConservation(uint96 amount, uint96 fee, uint96 maxFee) public {
        amount = uint96(bound(amount, 1, 1_000_000e6));
        fee = uint96(bound(fee, 0, amount));
        _payUsd(amount);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), amount, fee, maxFee, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        if (fee > maxFee) {
            vm.expectRevert(AgentStealthSettlement.FeeAboveCap.selector);
            AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
            assertEq(usd.balanceOf(stealth), amount);
        } else {
            AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
            assertEq(usd.balanceOf(treasury), uint256(amount) - fee);
            assertEq(usd.balanceOf(sponsor), fee);
            assertEq(usd.balanceOf(stealth), 0);
        }
    }

    // ------------------------------------------------------------ native payout binding

    function test_NativeSweepRedirectedTreasuryReverts() public {
        vm.prank(agent);
        settlement.payNative{value: 2 ether}(stealth, announcementPubKey, metadata, requestId);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(0), 2 ether, 0.001 ether, 0.01 ether, 0);
        bytes memory sig = _sign(stealthPk, a);
        a.treasury = stranger;
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.BadSignature.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        assertEq(stranger.balance, 0);
        assertEq(stealth.balance, 2 ether);
        assertEq(AgentStealthSettlement(payable(stealth)).sweepNonce(), 0);
    }

    function test_NativeSweepByUnsignedSponsorReverts() public {
        vm.prank(agent);
        settlement.payNative{value: 2 ether}(stealth, announcementPubKey, metadata, requestId);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(0), 2 ether, 0.001 ether, 0.01 ether, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(stranger);
        vm.expectRevert(AgentStealthSettlement.BadSponsor.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        assertEq(stranger.balance, 0);
        assertEq(stealth.balance, 2 ether);
    }

    function test_NativeSweepRejectingTreasuryRevertsAtomically() public {
        RejectEther rejecter = new RejectEther();
        vm.prank(agent);
        settlement.payNative{value: 2 ether}(stealth, announcementPubKey, metadata, requestId);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(0), 2 ether, 0.001 ether, 0.01 ether, 0);
        a.treasury = address(rejecter);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        vm.expectRevert(AgentStealthSettlement.TransferFailed.selector);
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        assertEq(stealth.balance, 2 ether);
        assertEq(AgentStealthSettlement(payable(stealth)).sweepNonce(), 0);
    }

    function testFuzz_NativeSweepPaysOnlySignedTreasuryAndSponsor(uint96 amount, uint96 fee, uint96 maxFee) public {
        amount = uint96(bound(amount, 1, 50 ether));
        fee = uint96(bound(fee, 0, amount));
        vm.prank(agent);
        settlement.payNative{value: amount}(stealth, announcementPubKey, metadata, requestId);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(0), amount, fee, maxFee, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        if (fee > maxFee) {
            vm.expectRevert(AgentStealthSettlement.FeeAboveCap.selector);
            AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
            assertEq(stealth.balance, amount);
        } else {
            AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
            assertEq(treasury.balance, uint256(amount) - fee);
            assertEq(sponsor.balance, fee);
            assertEq(stealth.balance, 0);
            assertEq(stranger.balance, 0);
        }
    }

    // ------------------------------------------------------------ gas

    function test_Gas_PayNative() public {
        vm.prank(agent);
        uint256 g = gasleft();
        settlement.payNative{value: 1 ether}(stealth, announcementPubKey, metadata, requestId);
        emit log_named_uint("payNative execution gas", g - gasleft());
    }

    function test_Gas_PayERC20() public {
        vm.prank(agent);
        uint256 g = gasleft();
        settlement.payERC20(address(usd), stealth, 100e6, announcementPubKey, metadata, requestId);
        emit log_named_uint("payERC20 execution gas (cold stealth balance)", g - gasleft());
    }

    function test_Gas_SweepERC20() public {
        _payUsd(100e6);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(usd), 100e6, 1e6, 2e6, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        uint256 g = gasleft();
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        emit log_named_uint("sweep7702 ERC20 execution gas", g - gasleft());
    }

    function test_Gas_SweepNative() public {
        vm.prank(agent);
        settlement.payNative{value: 2 ether}(stealth, announcementPubKey, metadata, requestId);
        _delegate();
        AgentStealthSettlement.SweepAuthorization memory a = _auth(address(0), 2 ether, 0.001 ether, 0.01 ether, 0);
        bytes memory sig = _sign(stealthPk, a);
        vm.prank(sponsor);
        uint256 g = gasleft();
        AgentStealthSettlement(payable(stealth)).sweep7702(a, sig);
        emit log_named_uint("sweep7702 native execution gas", g - gasleft());
    }
}

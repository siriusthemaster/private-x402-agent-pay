// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title AgentStealthSettlement
/// @notice Atomic ERC-5564 stealth payment settlement for HTTP 402 agent payments, and the
///         EIP-7702 delegation target used by the provider to consolidate stealth balances
///         into a treasury without the stealth account holding gas.
///
///         Payment path: the agent calls payNative or payERC20. The asset moves to the
///         one-time stealth address and the announcement is emitted in the same call, so a
///         payment can never be recorded without its announcement or the reverse.
///
///         Sweep path: the stealth account signs an EIP-7702 authorization delegating to this
///         contract and signs a SweepAuthorization. Any sponsor can submit it and is repaid
///         out of the swept asset, up to a signed maxFee cap. A per-account nonce prevents
///         replay.
contract AgentStealthSettlement {
    uint256 public constant SCHEME_ID = 1;

    /// @dev Implementation address. When executed through an EIP-7702 delegation,
    ///      address(this) is the stealth account, not this address.
    address private immutable self = address(this);

    bytes32 private constant SWEEP_TYPEHASH = keccak256(
        "SweepAuthorization(address stealth,address asset,address treasury,address sponsor,uint256 amount,uint256 fee,uint256 maxFee,uint256 nonce,uint256 deadline)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    /// @dev Per-account nonce, stored in the delegated stealth account's own storage.
    uint256 public sweepNonce;

    event Announcement(
        uint256 indexed schemeId,
        address indexed stealthAddress,
        address indexed caller,
        bytes announcementPubKey,
        bytes metadata
    );

    event StealthPayment(
        address indexed stealthAddress, address indexed asset, address indexed payer, uint256 amount, bytes32 requestId
    );

    event Swept(
        address indexed stealth, address indexed treasury, address indexed sponsor, address asset, uint256 amount, uint256 fee, uint256 nonce
    );

    error ZeroAmount();
    error InvalidStealthAddress();
    error InvalidAnnouncementKey();
    error TransferFailed();
    error NotDelegated();
    error WrongStealth();
    error BadSponsor();
    error BadTreasury();
    error Expired();
    error FeeAboveCap();
    error FeeAboveAmount();
    error BadNonce();
    error BadSignature();

    struct SweepAuthorization {
        address stealth;
        address asset; // address(0) for native ETH
        address treasury;
        address sponsor; // address(0) allows any submitter
        uint256 amount;
        uint256 fee;
        uint256 maxFee;
        uint256 nonce;
        uint256 deadline;
    }

    // ---------------------------------------------------------------- payment

    /// @notice Pay native ETH to a stealth address and announce it atomically.
    function payNative(address stealthAddress, bytes calldata announcementPubKey, bytes calldata metadata, bytes32 requestId)
        external
        payable
    {
        if (msg.value == 0) revert ZeroAmount();
        _checkPayment(stealthAddress, announcementPubKey);
        (bool ok,) = stealthAddress.call{value: msg.value}("");
        if (!ok) revert TransferFailed();
        _announce(stealthAddress, address(0), msg.value, announcementPubKey, metadata, requestId);
    }

    /// @notice Pay an ERC-20 asset to a stealth address and announce it atomically.
    function payERC20(
        address asset,
        address stealthAddress,
        uint256 amount,
        bytes calldata announcementPubKey,
        bytes calldata metadata,
        bytes32 requestId
    ) external {
        if (amount == 0) revert ZeroAmount();
        _checkPayment(stealthAddress, announcementPubKey);
        _safeTransferFrom(asset, msg.sender, stealthAddress, amount);
        _announce(stealthAddress, asset, amount, announcementPubKey, metadata, requestId);
    }

    function _checkPayment(address stealthAddress, bytes calldata announcementPubKey) private view {
        if (stealthAddress == address(0) || stealthAddress == address(this)) revert InvalidStealthAddress();
        // Compressed SEC1 public key: 33 bytes, prefix 0x02 or 0x03.
        if (announcementPubKey.length != 33) revert InvalidAnnouncementKey();
        uint8 prefix = uint8(announcementPubKey[0]);
        if (prefix != 0x02 && prefix != 0x03) revert InvalidAnnouncementKey();
    }

    function _announce(
        address stealthAddress,
        address asset,
        uint256 amount,
        bytes calldata announcementPubKey,
        bytes calldata metadata,
        bytes32 requestId
    ) private {
        emit Announcement(SCHEME_ID, stealthAddress, address(this), announcementPubKey, metadata);
        emit StealthPayment(stealthAddress, asset, msg.sender, amount, requestId);
    }

    // ---------------------------------------------------------------- sweep

    /// @notice EIP-712 digest a stealth account signs to authorize a sweep.
    function sweepDigest(SweepAuthorization calldata a) external view returns (bytes32) {
        return _digest(a);
    }

    function _digest(SweepAuthorization calldata a) private view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("AgentStealthSettlement"), keccak256("1"), block.chainid, self));
        bytes32 structHash = keccak256(
            abi.encode(
                SWEEP_TYPEHASH, a.stealth, a.asset, a.treasury, a.sponsor, a.amount, a.fee, a.maxFee, a.nonce, a.deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    /// @notice Executed in the context of the delegated stealth account. Anyone may submit.
    ///         The stealth account must hold no ETH requirement: the sponsor pays gas and is
    ///         reimbursed `fee` of the swept asset.
    function sweep7702(SweepAuthorization calldata a, bytes calldata signature) external {
        if (address(this) == self) revert NotDelegated();
        if (a.stealth != address(this)) revert WrongStealth();
        if (a.sponsor != address(0) && a.sponsor != msg.sender) revert BadSponsor();
        if (a.treasury == address(0) || a.treasury == address(this)) revert BadTreasury();
        if (block.timestamp > a.deadline) revert Expired();
        if (a.fee > a.maxFee) revert FeeAboveCap();
        if (a.amount == 0) revert ZeroAmount();
        if (a.fee > a.amount) revert FeeAboveAmount();
        if (a.nonce != sweepNonce) revert BadNonce();

        address signer = _recover(_digest(a), signature);
        if (signer != address(this)) revert BadSignature();

        sweepNonce = a.nonce + 1;

        uint256 net = a.amount - a.fee;
        // Native payouts are made here, inside the function that has just verified the stealth
        // account's EIP-712 signature over this exact SweepAuthorization. Both destinations are
        // bound before any ETH moves: `a.treasury` is covered by that signature, and the fee can
        // only go to msg.sender, further restricted when the signed `a.sponsor` is nonzero.
        // No caller can redirect either payout without the stealth key.
        if (a.asset == address(0)) {
            if (net != 0) {
                (bool netOk,) = a.treasury.call{value: net}("");
                if (!netOk) revert TransferFailed();
            }
            if (a.fee != 0) {
                (bool feeOk,) = msg.sender.call{value: a.fee}("");
                if (!feeOk) revert TransferFailed();
            }
        } else {
            _safeTransfer(a.asset, a.treasury, net);
            if (a.fee != 0) _safeTransfer(a.asset, msg.sender, a.fee);
        }
        emit Swept(address(this), a.treasury, msg.sender, a.asset, a.amount, a.fee, a.nonce);
    }

    function _recover(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) revert BadSignature();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert BadSignature();
        // Reject high-s malleability (EIP-2).
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert BadSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert BadSignature();
        return signer;
    }

    function _safeTransfer(address asset, address to, uint256 amount) private {
        _callAsset(asset, abi.encodeWithSelector(0xa9059cbb, to, amount));
    }

    function _safeTransferFrom(address asset, address from, address to, uint256 amount) private {
        _callAsset(asset, abi.encodeWithSelector(0x23b872dd, from, to, amount));
    }

    function _callAsset(address asset, bytes memory data) private {
        if (asset.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = asset.call(data);
        if (!ok) revert TransferFailed();
        if (ret.length != 0 && !(ret.length >= 32 && abi.decode(ret, (bool)))) revert TransferFailed();
    }

    receive() external payable {}
}

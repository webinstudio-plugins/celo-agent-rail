// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IERC20Minimal
/// @notice Minimal ERC-20 interface compatible with Mento Dollar (USDm / legacy cUSD, 18 decimals) on Celo.
interface IERC20Minimal {
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function approve(address spender, uint256 value) external returns (bool);
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

/// @title SafeERC20Minimal
/// @notice Minimal safe ERC-20 transfer wrapper checking both call success and optional bool return data.
library SafeERC20Minimal {
    error ERC20TransferFailed(address token, address to, uint256 amount);
    error ERC20TransferFromFailed(address token, address from, address to, uint256 amount);

    function safeTransfer(IERC20Minimal token, address to, uint256 amount) internal {
        (bool success, bytes memory data) = address(token).call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount)
        );
        if (!success || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert ERC20TransferFailed(address(token), to, amount);
        }
    }

    function safeTransferFrom(
        IERC20Minimal token,
        address from,
        address to,
        uint256 amount
    ) internal {
        (bool success, bytes memory data) = address(token).call(
            abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, to, amount)
        );
        if (!success || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert ERC20TransferFromFailed(address(token), from, to, amount);
        }
    }
}

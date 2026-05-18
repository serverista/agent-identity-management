package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// DeriveEVMKey derives a secp256k1 private key from an ed25519 private key seed.
func DeriveEVMKey(edPriv ed25519.PrivateKey) (*ecdsa.PrivateKey, error) {
	if len(edPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key size")
	}
	// The first 32 bytes of the ed25519 private key is the seed.
	seed := edPriv[:32]
	return ethcrypto.ToECDSA(seed)
}

// GetEVMAddress returns the Ethereum address corresponding to the given ecdsa private key.
func GetEVMAddress(privKey *ecdsa.PrivateKey) common.Address {
	return ethcrypto.PubkeyToAddress(privKey.PublicKey)
}

// SendEVMTransaction sends either a native token (ETH) or an ERC-20 token transaction.
func SendEVMTransaction(ctx context.Context, rpcURL string, privKey *ecdsa.PrivateKey, toAddressStr string, amount *big.Int, tokenAddressStr string) (string, error) {
	client, err := ethclient.DialContext(ctx, rpcURL)
	if err != nil {
		return "", fmt.Errorf("failed to dial rpc: %w", err)
	}
	defer client.Close()

	fromAddress := GetEVMAddress(privKey)
	toAddress := common.HexToAddress(toAddressStr)

	nonce, err := client.PendingNonceAt(ctx, fromAddress)
	if err != nil {
		return "", fmt.Errorf("failed to get nonce: %w", err)
	}

	chainID, err := client.ChainID(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to get chain ID: %w", err)
	}

	gasTipCap, err := client.SuggestGasTipCap(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to suggest gas tip cap: %w", err)
	}

	header, err := client.HeaderByNumber(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("failed to get latest header: %w", err)
	}

	var gasFeeCap *big.Int
	if header.BaseFee != nil {
		// GasFeeCap = (BaseFee * 2) + GasTipCap
		gasFeeCap = new(big.Int).Mul(header.BaseFee, big.NewInt(2))
		gasFeeCap.Add(gasFeeCap, gasTipCap)
	} else {
		gasFeeCap, err = client.SuggestGasPrice(ctx)
		if err != nil {
			return "", fmt.Errorf("failed to suggest gas price: %w", err)
		}
	}

	var txData []byte
	var value *big.Int
	var targetAddress common.Address

	// If tokenAddress is provided, we format an ERC-20 transfer.
	if strings.TrimSpace(tokenAddressStr) != "" {
		targetAddress = common.HexToAddress(tokenAddressStr)
		value = big.NewInt(0)

		// transfer(address,uint256)
		transferFnSignature := []byte("transfer(address,uint256)")
		hash := ethcrypto.Keccak256Hash(transferFnSignature)
		methodID := hash[:4]

		paddedAddress := common.LeftPadBytes(toAddress.Bytes(), 32)
		paddedAmount := common.LeftPadBytes(amount.Bytes(), 32)

		txData = append(txData, methodID...)
		txData = append(txData, paddedAddress...)
		txData = append(txData, paddedAmount...)
	} else {
		// Native token transfer
		targetAddress = toAddress
		value = amount
		txData = nil
	}

	// Estimate gas
	msg := ethereum.CallMsg{
		From:      fromAddress,
		To:        &targetAddress,
		GasTipCap: gasTipCap,
		GasFeeCap: gasFeeCap,
		Value:     value,
		Data:      txData,
	}

	gasLimit, err := client.EstimateGas(ctx, msg)
	if err != nil {
		if bal, balErr := client.BalanceAt(ctx, fromAddress, nil); balErr == nil && bal.Sign() == 0 {
			return "", fmt.Errorf("insufficient funds: the derived EVM address %s has 0 ETH on this network. Please fund it via a Base Sepolia faucet (e.g. https://www.basefaucet.com/) before executing transactions: %w", fromAddress.Hex(), err)
		}
		return "", fmt.Errorf("failed to estimate gas: %w", err)
	}

	// Add a 20% buffer to the estimated gas limit for safety.
	gasLimit = gasLimit * 120 / 100

	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     nonce,
		GasTipCap: gasTipCap,
		GasFeeCap: gasFeeCap,
		Gas:       gasLimit,
		To:        &targetAddress,
		Value:     value,
		Data:      txData,
	})

	signedTx, err := types.SignTx(tx, types.LatestSignerForChainID(chainID), privKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign transaction: %w", err)
	}

	err = client.SendTransaction(ctx, signedTx)
	if err != nil {
		return "", fmt.Errorf("failed to send transaction: %w", err)
	}

	return signedTx.Hash().Hex(), nil
}

// ParseAmount parses an amount string (e.g. "12.345") and scales it by decimals to return the integer value (wei).
func ParseAmount(amountStr string, decimals uint8) (*big.Int, error) {
	amountFloat, _, err := big.ParseFloat(amountStr, 10, 256, big.ToNearestEven)
	if err != nil {
		return nil, fmt.Errorf("invalid amount: %w", err)
	}

	multiplier := new(big.Float).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals)), nil))
	scaled := new(big.Float).Mul(amountFloat, multiplier)

	result := new(big.Int)
	scaled.Int(result)
	return result, nil
}

// GetTokenDecimals queries the ERC-20 contract's decimals() function to return its decimal precision.
func GetTokenDecimals(ctx context.Context, rpcURL string, tokenAddressStr string) (uint8, error) {
	client, err := ethclient.DialContext(ctx, rpcURL)
	if err != nil {
		return 0, fmt.Errorf("failed to dial rpc: %w", err)
	}
	defer client.Close()

	tokenAddress := common.HexToAddress(tokenAddressStr)
	decimalsFnSignature := []byte("decimals()")
	hash := ethcrypto.Keccak256Hash(decimalsFnSignature)
	methodID := hash[:4]

	msg := ethereum.CallMsg{
		To:   &tokenAddress,
		Data: methodID,
	}

	result, err := client.CallContract(ctx, msg, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to call decimals(): %w", err)
	}

	if len(result) == 0 {
		return 0, fmt.Errorf("empty response: make sure the contract address is correct and exists on the specified RPC network (did you omit the testnet --rpc flag?)")
	}

	// The result is a 32-byte word (uint256 or uint8 padded to 32 bytes)
	decimals := big.NewInt(0).SetBytes(result)
	return uint8(decimals.Uint64()), nil
}

// FormatAmount formats a scaled integer amount (wei) to its human-readable decimal float representation.
func FormatAmount(amount *big.Int, decimals uint8) string {
	amountFloat := new(big.Float).SetInt(amount)
	multiplier := new(big.Float).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals)), nil))
	scaled := new(big.Float).Quo(amountFloat, multiplier)
	return scaled.Text('f', -1)
}

// GetNativeBalance retrieves the native currency (ETH) balance of a given owner address.
func GetNativeBalance(ctx context.Context, rpcURL string, ownerAddress common.Address) (*big.Int, error) {
	client, err := ethclient.DialContext(ctx, rpcURL)
	if err != nil {
		return nil, fmt.Errorf("failed to dial rpc: %w", err)
	}
	defer client.Close()

	return client.BalanceAt(ctx, ownerAddress, nil)
}

// GetTokenBalance queries the ERC-20 contract for the balance of a given owner address.
func GetTokenBalance(ctx context.Context, rpcURL string, tokenAddressStr string, ownerAddress common.Address) (*big.Int, error) {
	client, err := ethclient.DialContext(ctx, rpcURL)
	if err != nil {
		return nil, fmt.Errorf("failed to dial rpc: %w", err)
	}
	defer client.Close()

	tokenAddress := common.HexToAddress(tokenAddressStr)
	balanceOfFnSignature := []byte("balanceOf(address)")
	hash := ethcrypto.Keccak256Hash(balanceOfFnSignature)
	methodID := hash[:4]

	paddedAddress := common.LeftPadBytes(ownerAddress.Bytes(), 32)
	txData := append(methodID, paddedAddress...)

	msg := ethereum.CallMsg{
		To:   &tokenAddress,
		Data: txData,
	}

	result, err := client.CallContract(ctx, msg, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to call balanceOf(): %w", err)
	}

	if len(result) == 0 {
		return nil, fmt.Errorf("empty response: make sure the contract address is correct and exists on the specified RPC network (did you omit the testnet --rpc flag?)")
	}

	return big.NewInt(0).SetBytes(result), nil
}



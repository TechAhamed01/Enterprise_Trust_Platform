package main

import (
	"encoding/json"
	"fmt"
	"log"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// SmartContract provides functions for managing a TrustProof
type SmartContract struct {
	contractapi.Contract
}

// TrustProof describes basic details of what makes up a simple proof
type TrustProof struct {
	TransactionID string `json:"transaction_id"`
	Hash          string `json:"hash"`
	Signature     string `json:"signature"`
	Table         string `json:"table"`
}

// PutTrustProof issues a new TrustProof to the world state with given details.
func (s *SmartContract) PutTrustProof(ctx contractapi.TransactionContextInterface, payload string) error {
	var proof TrustProof
	err := json.Unmarshal([]byte(payload), &proof)
	if err != nil {
		return fmt.Errorf("failed to unmarshal JSON: %v", err)
	}

	proofJSON, err := json.Marshal(proof)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(proof.TransactionID, proofJSON)
}

// GetTrustProof returns the TrustProof stored in the world state with given id.
func (s *SmartContract) GetTrustProof(ctx contractapi.TransactionContextInterface, id string) (string, error) {
	proofJSON, err := ctx.GetStub().GetState(id)
	if err != nil {
		return "", fmt.Errorf("failed to read from world state: %v", err)
	}
	if proofJSON == nil {
		return "", fmt.Errorf("the proof %s does not exist", id)
	}

	return string(proofJSON), nil
}

func main() {
	trustProofChaincode, err := contractapi.NewChaincode(&SmartContract{})
	if err != nil {
		log.Panicf("Error creating trustproof chaincode: %v", err)
	}

	if err := trustProofChaincode.Start(); err != nil {
		log.Panicf("Error starting trustproof chaincode: %v", err)
	}
}

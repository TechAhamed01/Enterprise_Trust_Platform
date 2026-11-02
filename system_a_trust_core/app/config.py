import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    PROJECT_NAME: str = "Enterprise Trust Platform - System A (Trust Core Gateway)"
    API_V1_STR: str = "/api/v1"
    
    # Fabric Configuration
    FABRIC_TEST_NETWORK_PATH: str = "/mnt/c/Enterprise-Trust-Platform/fabric-samples/test-network"
    FABRIC_CHANNEL: str = os.getenv("FABRIC_CHANNEL", "etp-channel")
    FABRIC_CHAINCODE: str = "trustproof"
    FABRIC_ORDERER: str = "localhost:7050"
    FABRIC_ORDERER_HOSTNAME: str = "orderer.example.com"
    FABRIC_PEER: str = "localhost:7051"
    FABRIC_ORG_MSP: str = "Org1MSP"
    
    # Redis Cache Configuration
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    
    class Config:
        case_sensitive = True

settings = Settings()

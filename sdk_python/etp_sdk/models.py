from pydantic import BaseModel
from typing import Any, Dict

class SDKEvent(BaseModel):
    transaction_id: str
    app_id: str
    table: str
    record_key: str
    operation: str
    payload: Dict[str, Any]
    timestamp: str

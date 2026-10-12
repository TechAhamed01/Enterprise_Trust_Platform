import sys
import os
import pytest

# Ensure we can import sdk_python
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from sdk_python.etp_sdk.interceptor import DBInterceptor

class MockDBAdapter:
    def __init__(self):
        self.queries = []
        
    def execute_query(self, query, params):
        self.queries.append((query, params))
        return [{"status": "success"}]

def test_interceptor_wraps_crud():
    mock_db = MockDBAdapter()
    interceptor = DBInterceptor(mock_db)
    
    query = "UPDATE bank_accounts SET balance = %s WHERE account_id = %s"
    params = (5000.0, "ACC1023")
    payload = {"balance": 5000.0}
    
    # Simulate an intercepted update
    res = interceptor.execute_and_protect(
        query=query, 
        params=params, 
        table="bank_accounts", 
        record_key="ACC1023", 
        operation="UPDATE", 
        payload_dict=payload
    )
    
    # Assert underlying DB adapter was successfully called with the right query
    assert len(mock_db.queries) == 1
    assert mock_db.queries[0][0] == query
    assert mock_db.queries[0][1] == params
    
    # Assert return result passes through correctly
    assert res == [{"status": "success"}]
    
    print("Interceptor successfully wrapped DB execution without breaking transaction flow.")

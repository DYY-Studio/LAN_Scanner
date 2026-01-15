from pydantic import BaseModel, Field
from typing import Literal, Optional

class PortResult(BaseModel):
    port: int
    protocol: Literal['tcp', 'udp'] # 为UDP预留了拓展空间，但是应该不会写的
    state: Literal['open', 'closed', 'filtered', 'unknown']
    service: Optional[str] = None

class HostDiscoveryResult(BaseModel):
    ip: str
    mac: Optional[str] = None
    hostname: Optional[str] = None
    manuf: Optional[str] = None
    methods: set[str] = Field(default_factory=set)
    
    class Config:
        arbitrary_types_allowed = True
from pydantic import BaseModel, Field, field_validator, ConfigDict
from typing import Literal

class Model(BaseModel):
    model_config = ConfigDict(extra='forbid')

class Credentials(Model):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    code: str = Field(default='', max_length=6)

    @field_validator('email')
    @classmethod
    def email_valid(cls, v):
        v = v.strip().lower()
        if '@' not in v or '.' not in v.rsplit('@', 1)[1] or any((c.isspace() for c in v)):
            raise ValueError('Valid email required')
        return v

class Verify(Model):
    email: str = Field(max_length=254)
    code: str = Field(pattern='^\\d{6}$')

class Email(Model):
    email: str = Field(min_length=3, max_length=254)

class Password(Model):
    password: str = Field(min_length=12, max_length=256)

class KeyCreate(Model):
    name: str = Field(min_length=1, max_length=80)
    scopes: list[Literal['read', 'write', 'admin']] = Field(default_factory=lambda: ['read'], min_length=1, max_length=3)
    days: int = Field(default=30, ge=1, le=365)
    honey: bool = False
    require_signature: bool = True

class Policy(Model):
    threshold: int = Field(default=80, ge=40, le=100)
    limit_count: int = Field(default=30, ge=5, le=1000)

class Profile(Model):
    display_name: str = Field(default='', max_length=100)
    company: str = Field(default='', max_length=100)

class MFA(Model):
    factor_id: str = Field(default='', max_length=100)
    code: str = Field(default='', max_length=6)

class StepUp(Model):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(default='', max_length=6)

class Lab(Model):
    scenario: Literal['normal', 'burst', 'scope', 'honey', 'replay', 'ip', 'device', 'timing', 'brute']

class Invite(Model):
    email: str = Field(min_length=3, max_length=254)
    role: Literal['analyst', 'viewer'] = 'viewer'

class Accept(Model):
    token: str = Field(min_length=32, max_length=200)

class ExternalAuth(Model):
    provider: Literal['supabase', 'google']
    token: str = Field(min_length=1, max_length=4096)
    email: str = Field(default='', max_length=254)
    name: str = Field(default='', max_length=100)

class TestSignedRequest(Model):
    key_secret: str = Field(min_length=10, max_length=128)
    resource: str = Field(default='read', max_length=50)
    method: Literal['GET', 'POST'] = 'GET'
    body: str = Field(default='', max_length=65536)



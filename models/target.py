"""
NEMESIS-CLI Target and Recon Models
================================
Pydantic models for reconnaissance data.
"""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class TargetType(str, Enum):
    """Type of scan target."""

    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"


class Target(BaseModel):
    """Represents a scan target."""

    identifier: str = Field(..., description="Domain, IP, or CIDR notation")
    type: TargetType = Field(default=TargetType.DOMAIN)
    notes: str | None = None
    tags: list[str] = Field(default_factory=list)

    @classmethod
    def from_string(cls, target: str) -> "Target":
        """Create Target from string, auto-detecting type."""
        import re

        # CIDR pattern
        if "/" in target and re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", target):
            return cls(identifier=target, type=TargetType.CIDR)

        # IP pattern
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", target):
            return cls(identifier=target, type=TargetType.IP)

        # URL pattern
        if target.startswith(("http://", "https://")):
            return cls(identifier=target, type=TargetType.URL)

        # Default to domain
        return cls(identifier=target, type=TargetType.DOMAIN)


class PortInfo(BaseModel):
    """Information about a discovered port."""

    port: int
    state: str = "open"
    protocol: str = "tcp"
    service: str | None = None
    version: str | None = None
    banner: str | None = None


class DomainInfo(BaseModel):
    """Information about a discovered subdomain."""

    name: str
    resolved_ips: list[str] = Field(default_factory=list)
    cname: str | None = None
    is_wildcard: bool = False


class HttpService(BaseModel):
    """Information about an HTTP service."""

    url: str
    status_code: int
    title: str | None = None
    server: str | None = None
    technologies: list[str] = Field(default_factory=list)
    content_length: int | None = None
    redirect_url: str | None = None
    response_time_ms: float | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    tls_info: dict | None = None


class WhoisInfo(BaseModel):
    """WHOIS lookup results."""

    registrar: str | None = None
    org: str | None = None
    creation_date: str | None = None
    expiration_date: str | None = None
    updated_date: str | None = None
    name_servers: list[str] = Field(default_factory=list)
    status: list[str] = Field(default_factory=list)
    dnssec: str | None = None
    emails: list[str] = Field(default_factory=list)
    country: str | None = None
    raw: str | None = None


class ReconResult(BaseModel):
    """Complete reconnaissance results."""

    target: Target
    started_at: datetime = Field(default_factory=datetime.now)
    finished_at: datetime | None = None
    duration_seconds: float | None = None

    open_ports: list[PortInfo] = Field(default_factory=list)
    subdomains: list[DomainInfo] = Field(default_factory=list)
    http_services: list[HttpService] = Field(default_factory=list)
    whois: WhoisInfo | None = None

    # Statistics
    ports_scanned: int = 0
    subdomains_checked: int = 0
    http_probed: int = 0

    # Errors and warnings
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def complete(self):
        """Mark reconnaissance as complete."""
        self.finished_at = datetime.now()
        self.duration_seconds = (self.finished_at - self.started_at).total_seconds()

    @property
    def summary(self) -> dict:
        """Get result summary."""
        return {
            "target": self.target.identifier,
            "duration": f"{self.duration_seconds:.1f}s" if self.duration_seconds else "in progress",
            "open_ports": len(self.open_ports),
            "subdomains": len(self.subdomains),
            "http_services": len(self.http_services),
            "errors": len(self.errors),
        }

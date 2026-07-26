# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

from genlayer import *

import json

# Example consumer of the CredentialFreshnessRegistry oracle surface.
#
# This contract is illustrative documentation for integrators. It shows the
# smallest useful pattern: gate an action on a live, consensus-verified,
# still-FRESH credential without re-implementing any verification logic.
#
# The registry exposes deterministic views:
#   is_verified(claim_id) -> bool      (status VERIFIED and freshness FRESH)
#   get_freshness(claim_id) -> str     (NONE | FRESH | STALE | EXPIRED)
#   get_claim(claim_id) -> json str    (full decision record)


@gl.contract_interface
class CredentialRegistryIface:
    class View:
        def is_verified(self, claim_id: str) -> bool: ...
        def get_freshness(self, claim_id: str) -> str: ...
        def get_claim(self, claim_id: str) -> str: ...

    class Write:
        pass


class Contract(gl.Contract):
    registry_address: Address
    enrollments: TreeMap[str, str]  # member address hex -> claim_id used

    def __init__(self, registry_address: str):
        self.registry_address = Address(registry_address)

    @gl.public.write
    def enroll(self, claim_id: str) -> None:
        # Admit a member only while their credential claim is VERIFIED and
        # FRESH according to decentralized consensus in the registry.
        registry = CredentialRegistryIface(self.registry_address)
        if not registry.view().is_verified(claim_id):
            raise gl.vm.UserError(
                "Credential is not verified and fresh; renew it via "
                "reverify_claim on the registry first"
            )
        sender = gl.message.sender_address
        try:
            sender_hex = sender.as_hex
        except Exception:
            sender_hex = str(sender)
        self.enrollments[sender_hex.lower()] = claim_id

    @gl.public.view
    def is_enrolled(self, member_address: str) -> bool:
        return member_address.strip().lower() in self.enrollments

    @gl.public.view
    def enrollment_claim(self, member_address: str) -> str:
        key = member_address.strip().lower()
        if key not in self.enrollments:
            raise gl.vm.UserError("Member is not enrolled")
        return self.enrollments[key]

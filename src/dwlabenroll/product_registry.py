"""Product namespaces for independently administered enrollment."""

from pathlib import Path

from .domain import EnrollmentError
from .gateway import OpenSshExecutor, TaskGateway
from .host_proof import ProductScope
from .staff import SystemIdentityDirectory
from .storage import FileRegistry, PrivateStorage


class ProductRegistries:
    """Open separate root-owned registry, keys and audit storage per product."""

    def __init__(self, base: Path) -> None:
        self._base = base

    def open(self, scope: ProductScope, *, create: bool = False) -> FileRegistry:
        """Return an isolated registry; ordinary requests cannot create it."""
        base = PrivateStorage(self._base)
        base.validate()
        components = ("products", scope.provider, scope.product)
        root = base.key_directory(*components) if create else self._base.joinpath(*components)
        storage = PrivateStorage(root)
        storage.validate()
        return FileRegistry(storage)


class ProductGateway:
    """Route by product, then authorize the verified peer within that product."""

    def __init__(self, base: FileRegistry) -> None:
        self._base = base

    def process(self, uid: int, operation: str, fields: dict) -> dict:
        """Dispatch a scoped or existing legacy request without any fallback."""
        repository = self._base
        if "provider" in fields or "product" in fields:
            fields = dict(fields)
            scope = ProductScope(fields.pop("provider", None), fields.pop("product", None))
            repository = ProductRegistries(self._base.storage.root).open(scope)
        return TaskGateway(repository, SystemIdentityDirectory(), OpenSshExecutor()).process(uid, operation, fields)

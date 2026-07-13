"""GCP Vertex AI inventory pass.

Mirrors the shape of platform/lambda/shasta_runner_azure/app/ai_pass.py:
  - Entry: run_ai_pass(client, *, project_id, tenant_id) -> {entities, edges, findings}
  - Returns lists of EntityEmission / EdgeEmission / FindingEmission dataclasses
    (NOT dicts) so unified_writer.commit_scan downstream works.
  - Wrapper in main.py (Task 9) feeds the dict to commit_scan via a ScanUnit.

Shasta has no GCP AI coverage, so this rolls its own enumeration via
google-cloud-aiplatform (vendored in the Dockerfile in Slice 0).
"""
from __future__ import annotations

from typing import Any

from google.cloud import aiplatform_v1

from detectors.base import EdgeEmission, EntityEmission, FindingEmission

_DETECTOR_ID = "gcp_ai_pass"
_DETECTOR_VERSION = "0.1"
_LOCATION = "us-central1"
_API_ENDPOINT = f"{_LOCATION}-aiplatform.googleapis.com"


def _mk_client(client_cls, creds):
    """Instantiate an aiplatform_v1 service client scoped to our region.

    The default endpoint is `aiplatform.googleapis.com` (global) which
    rejects regional `parent=projects/*/locations/us-central1` with
    "The provided location ID doesn't match the endpoint. The valid
    location ID is `global`." — Model Registry / Endpoint / Index /
    Dataset APIs are regional; the client must be pinned to a
    regional endpoint (`us-central1-aiplatform.googleapis.com`).
    """
    from google.api_core.client_options import ClientOptions
    opts = ClientOptions(api_endpoint=_API_ENDPOINT)
    return client_cls(credentials=creds, client_options=opts) if creds \
        else client_cls(client_options=opts)


# --- natural-key helpers -----------------------------------------------------

def _last_segment(full_name: str) -> str:
    parts = full_name.split("/")
    return parts[-1] if parts else full_name


def _nk(project_id: str, resource_kind: str, full_name: str) -> str:
    """gcp/{project}/{kind}/{id}"""
    return f"gcp/{project_id}/{resource_kind}/{_last_segment(full_name)}"


# --- enumerate ---------------------------------------------------------------

def _list_models(
    project_id: str, tenant_id: str, creds: Any = None,
) -> tuple[list[EntityEmission], list[EdgeEmission]]:
    client = _mk_client(aiplatform_v1.ModelServiceClient, creds)
    parent = f"projects/{project_id}/locations/{_LOCATION}"
    entities: list[EntityEmission] = []
    edges: list[EdgeEmission] = []
    for m in client.list_models(parent=parent):
        nk = _nk(project_id, "models", m.name)
        entities.append(EntityEmission(
            tenant_id=tenant_id, kind="ai_model", natural_key=nk,
            display_name=m.display_name or _last_segment(m.name),
            domain="ai",
            attributes={"provider": "vertex"},
            evidence_packet={"resource_name": m.name},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
        edges.append(EdgeEmission(
            tenant_id=tenant_id,
            source_kind="gcp_project", source_natural_key=f"gcp/{project_id}",
            target_kind="ai_model", target_natural_key=nk,
            kind="contains", attributes={},
            evidence_packet={"version": "0.1", "via": "ai_discovery"},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
    return entities, edges


def _list_endpoints(
    project_id: str, tenant_id: str, creds: Any = None,
) -> tuple[list[EntityEmission], list[EdgeEmission], list[FindingEmission]]:
    client = _mk_client(aiplatform_v1.EndpointServiceClient, creds)
    parent = f"projects/{project_id}/locations/{_LOCATION}"
    entities: list[EntityEmission] = []
    edges: list[EdgeEmission] = []
    findings: list[FindingEmission] = []
    for ep in client.list_endpoints(parent=parent):
        ep_nk = _nk(project_id, "endpoints", ep.name)
        deployed = ep.deployed_models or []
        network = ep.network or ""
        entities.append(EntityEmission(
            tenant_id=tenant_id, kind="vertex_endpoint", natural_key=ep_nk,
            display_name=ep.display_name or _last_segment(ep.name),
            domain="ai",
            attributes={"deployed_count": len(deployed), "network": network},
            evidence_packet={"resource_name": ep.name},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
        # project contains endpoint
        edges.append(EdgeEmission(
            tenant_id=tenant_id,
            source_kind="gcp_project", source_natural_key=f"gcp/{project_id}",
            target_kind="vertex_endpoint", target_natural_key=ep_nk,
            kind="contains", attributes={},
            evidence_packet={"version": "0.1", "via": "ai_discovery"},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
        # endpoint serves each deployed model
        for dm in deployed:
            model_ref = getattr(dm, "model", "") or ""
            if not model_ref:
                continue
            edges.append(EdgeEmission(
                tenant_id=tenant_id,
                source_kind="vertex_endpoint", source_natural_key=ep_nk,
                target_kind="ai_model",
                target_natural_key=_nk(project_id, "models", model_ref),
                kind="serves", attributes={},
                evidence_packet={"version": "0.1", "via": "ai_discovery"},
                detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
            ))
        if not network:
            # Public endpoint — no Private Service Connect / VPC-SC.
            findings.append(FindingEmission(
                tenant_id=tenant_id,
                finding_type="gcp_vertex_endpoint_exposed",
                severity="high",
                title="Vertex endpoint reachable without VPC-SC / Private Service Connect",
                description=(
                    f"Endpoint {ep.name} has no `network` attribute set; "
                    "deployed models are reachable on the public internet."
                ),
                subject_entity_kind="vertex_endpoint",
                subject_entity_natural_key=ep_nk,
                subject_type="vertex_endpoint", subject_ref=ep.name,
                evidence_packet={"resource_name": ep.name, "network": network},
                confidence="high",
                frameworks={},  # framework registry rules fill these
                domain="ai", status="fail",
                region=_LOCATION,
            ))
    return entities, edges, findings


def _list_indexes(
    project_id: str, tenant_id: str, creds: Any = None,
) -> tuple[list[EntityEmission], list[EdgeEmission]]:
    client = _mk_client(aiplatform_v1.IndexServiceClient, creds)
    parent = f"projects/{project_id}/locations/{_LOCATION}"
    entities: list[EntityEmission] = []
    edges: list[EdgeEmission] = []
    for idx in client.list_indexes(parent=parent):
        nk = _nk(project_id, "indexes", idx.name)
        entities.append(EntityEmission(
            tenant_id=tenant_id, kind="ai_vector_db", natural_key=nk,
            display_name=idx.display_name or _last_segment(idx.name),
            domain="ai",
            attributes={"provider": "vertex"},
            evidence_packet={"resource_name": idx.name},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
        edges.append(EdgeEmission(
            tenant_id=tenant_id,
            source_kind="gcp_project", source_natural_key=f"gcp/{project_id}",
            target_kind="ai_vector_db", target_natural_key=nk,
            kind="contains", attributes={},
            evidence_packet={"version": "0.1", "via": "ai_discovery"},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
    return entities, edges


def _list_datasets(
    project_id: str, tenant_id: str, creds: Any = None,
) -> tuple[list[EntityEmission], list[EdgeEmission]]:
    client = _mk_client(aiplatform_v1.DatasetServiceClient, creds)
    parent = f"projects/{project_id}/locations/{_LOCATION}"
    entities: list[EntityEmission] = []
    edges: list[EdgeEmission] = []
    for ds in client.list_datasets(parent=parent):
        nk = _nk(project_id, "datasets", ds.name)
        entities.append(EntityEmission(
            tenant_id=tenant_id, kind="ai_dataset", natural_key=nk,
            display_name=ds.display_name or _last_segment(ds.name),
            domain="ai",
            attributes={"provider": "vertex"},
            evidence_packet={"resource_name": ds.name},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
        edges.append(EdgeEmission(
            tenant_id=tenant_id,
            source_kind="gcp_project", source_natural_key=f"gcp/{project_id}",
            target_kind="ai_dataset", target_natural_key=nk,
            kind="contains", attributes={},
            evidence_packet={"version": "0.1", "via": "ai_discovery"},
            detector_id=_DETECTOR_ID, detector_version=_DETECTOR_VERSION,
        ))
    return entities, edges


# --- public entrypoint -------------------------------------------------------

def run_ai_pass(
    client: Any, *, project_id: str, tenant_id: str
) -> dict[str, list]:
    """Enumerate Vertex resources in the GCP project; emit
    EntityEmission/EdgeEmission/FindingEmission dataclasses.

    `client` is the Shasta GCPClient instance passed in by the runner wrapper
    (`_ai_unit` in main.py). We extract `client.credentials` and pass those to
    each `aiplatform_v1.*ServiceClient` constructor so they authenticate as
    the impersonated WIF service account. Without this, the constructors call
    `google.auth.default()` which fails on Lambda / ECS Fargate with
    DefaultCredentialsError (no metadata server, no GOOGLE_APPLICATION_CREDENTIALS)
    and the AI pass silently emits zero entities.

    Notebook + Agent Engine enumeration is intentionally omitted in this
    slice — add when demo seeding (Slice 5) requires them.
    """
    creds = getattr(client, "credentials", None)

    entities: list[EntityEmission] = []
    edges: list[EdgeEmission] = []
    findings: list[FindingEmission] = []

    m_e, m_g = _list_models(project_id, tenant_id, creds)
    entities.extend(m_e)
    edges.extend(m_g)

    ep_e, ep_g, ep_f = _list_endpoints(project_id, tenant_id, creds)
    entities.extend(ep_e)
    edges.extend(ep_g)
    findings.extend(ep_f)

    idx_e, idx_g = _list_indexes(project_id, tenant_id, creds)
    entities.extend(idx_e)
    edges.extend(idx_g)

    ds_e, ds_g = _list_datasets(project_id, tenant_id, creds)
    entities.extend(ds_e)
    edges.extend(ds_g)

    return {"entities": entities, "edges": edges, "findings": findings}

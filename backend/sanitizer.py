import json
import re
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

# Custom recognizer to catch synthetic/alphanumeric names (e.g., Andrea7 Fritsch593)
alphanumeric_name_pattern = Pattern(
    name="synthetic_name_pattern",
    regex=r"\b[A-Z][a-z]+\d+\b",
    score=0.85,
)
analyzer.registry.add_recognizer(
    PatternRecognizer(supported_entity="PERSON", patterns=[alphanumeric_name_pattern])
)

PII_ENTITIES = [
    "PERSON",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "LOCATION",
    "US_SSN",
    "DATE_TIME",
    "MEDICAL_LICENSE",
]


def extract_clinical_summary(fhir_bytes: bytes) -> str:
    """Extracts clinical entries while deterministically redacting structured Patient PII."""
    bundle = json.loads(fhir_bytes.decode("utf-8"))
    if bundle.get("resourceType") != "Bundle":
        raise ValueError("Invalid file: expected a FHIR R4 Bundle.")

    lines = []
    for entry in bundle.get("entry", []):
        resource = entry.get("resource", {})
        rtype = resource.get("resourceType")

        if rtype == "Patient":
            # Deterministic redaction of known structured FHIR Patient fields
            gender = resource.get("gender", "Unknown")
            lines.append(f"Patient: [PATIENT_NAME_REDACTED], DOB: [DOB_REDACTED], Gender: {gender}")

        elif rtype == "Condition":
            cond = resource.get("code", {}).get("text")
            status = resource.get("clinicalStatus", {}).get("coding", [{}])[0].get("code")
            if cond:
                lines.append(f"Condition ({status}): {cond}")

        elif rtype == "Observation":
            obs_name = resource.get("code", {}).get("text")
            val_qty = resource.get("valueQuantity", {})
            if obs_name and val_qty:
                lines.append(f"Lab/Observation: {obs_name} = {val_qty.get('value')} {val_qty.get('unit', '')}")

        elif rtype == "MedicationRequest":
            med = resource.get("medicationCodeableConcept", {}).get("text")
            if med:
                lines.append(f"Medication: {med}")

    return "\n".join(lines)


def redact_pii(raw_text: str) -> dict:
    """Runs secondary NLP + regex PII scrubbing across unstructured clinical text."""
    results = analyzer.analyze(
        text=raw_text,
        entities=PII_ENTITIES,
        language="en",
        score_threshold=0.6,
    )

    operators = {
        entity: OperatorConfig("replace", {"new_value": f"[{entity}]"})
        for entity in PII_ENTITIES
    }

    anonymized = anonymizer.anonymize(
        text=raw_text,
        analyzer_results=results,
        operators=operators,
    )

    return {
        "sanitized_text": anonymized.text,
        "entities_redacted": [
            {"entity_type": r.entity_type, "score": round(r.score, 2)}
            for r in results
        ],
    }
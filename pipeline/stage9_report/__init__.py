"""Stage 9 — Report Generation.

Produces the artifacts a security team actually needs after an analysis:

  * a polished CERT-In-ready PDF threat report (``pdf_generator``), and
  * machine-readable IOCs in both a simple SIEM-friendly JSON bundle and
    the STIX 2.1 cyber-threat-intelligence standard (``ioc_exporter``).
"""

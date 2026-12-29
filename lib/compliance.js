
import { isOpenFinding } from './findings.js';

export const COMPLIANCE_FRAMEWORKS = [
  {
    id: 'nta-2077',
    name: 'NTA Cyber Security Byelaw',
    name_ne: 'नेपाल दूरसञ्चार प्राधिकरण साइबर सुरक्षा विनियमावली',
    jurisdiction: 'Nepal',
    region: 'nepal',
    version: '2077 (2020)',
    status: 'informational_mapping',
    regulator_note: 'For licensees of the Nepal Telecommunications Authority. IshAstra sends no report to the authority.',
    provider_licensing: 'The yearly information system audit is done by an auditor that NTA or the Government of Nepal designated (Clause 55).',
    checked: '2026-12-24',
    sources: [
      { title: 'NTA Cyber Security Byelaw, 2077 (2020)', url: 'https://database.cyberpolicyportal.org/api/files/1664278722828uzjbq7hmnsg.pdf' },
    ],
    controls: [
      { id: 'NTA-2077-C31', clause: 'Clause 31 (i)–(ii)', title: 'Regular penetration tests of critical infrastructure and vulnerability assessment of equipment', frequency: 'Regular', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'NTA-2077-C49', clause: 'Clause 49', title: 'Web and mobile applications thoroughly tested for vulnerabilities before deployment', frequency: 'Before each deployment', evidence_type: 'assessment_job' },
      { id: 'NTA-2077-C53', clause: 'Clause 53', title: 'Regular audits by an internal security audit team, with a report to NTA every six months', frequency: 'Every 6 months', evidence_type: 'reviewer_attestation, signed_evidence_bundle, report_to_regulator' },
      { id: 'NTA-2077-C54', clause: 'Clause 54', title: 'Penetration testing and vulnerability assessment every three months, with the required rectifications', frequency: 'Quarterly', evidence_type: 'assessment_job, reviewer_attestation, findings_remediation, retest' },
      { id: 'NTA-2077-C55', clause: 'Clause 55', title: 'Annual information system audit by an auditor designated by NTA or the Government of Nepal', frequency: 'Annual', evidence_type: 'reviewer_attestation, signed_evidence_bundle, designated_auditor_report' },
      { id: 'NTA-2077-C56', clause: 'Clause 56', title: 'Vulnerabilities and gaps that the auditors identified are rectified at the soonest', frequency: 'After each audit', evidence_type: 'findings_remediation, retest' },
    ],
  },
  {
    id: 'nrb-crg-2023',
    name: 'NRB Cyber Resilience Guidelines',
    name_ne: 'नेपाल राष्ट्र बैंक साइबर रेजिलियन्स मार्गनिर्देशन',
    jurisdiction: 'Nepal',
    region: 'nepal',
    version: '2023',
    status: 'informational_mapping',
    regulator_note: 'For institutions licensed by Nepal Rastra Bank. IshAstra covers part of the testing chapter only.',
    provider_licensing: 'Tests are carried out by independent parties, internal or external (§141).',
    checked: '2026-12-24',
    sources: [
      { title: 'NRB Cyber Resilience Guidelines 2023', url: 'https://www.nrb.org.np/contents/uploads/2023/08/Cyber-Resilience-Guidelines-2023.pdf' },
    ],
    controls: [
      { id: 'NRB-CRG-141', clause: 'CRG 2023 §141', title: 'Tests carried out by independent parties, internal or external', frequency: 'Each test', evidence_type: 'reviewer_attestation' },
      { id: 'NRB-CRG-143', clause: 'CRG 2023 §§140, 143', title: 'Vulnerabilities found in tests are resolved, and a later validation shows that the gaps are closed', frequency: 'After each test', evidence_type: 'findings_remediation, retest' },
      { id: 'NRB-CRG-145', clause: 'CRG 2023 §145', title: 'Regular vulnerability scans of external-facing services and of internal systems and networks', frequency: 'Regular', evidence_type: 'assessment_job' },
      { id: 'NRB-CRG-146-147', clause: 'CRG 2023 §§146–147', title: 'Vulnerability assessments before services are deployed or redeployed, and regularly on running services', frequency: 'Before each deployment and regular', evidence_type: 'assessment_job' },
      { id: 'NRB-CRG-155-156', clause: 'CRG 2023 §§155–156', title: 'Penetration tests regularly and whenever systems are deployed or get a major update', frequency: 'Regular and after major updates', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'NRB-CRG-159', clause: 'CRG 2023 §159', title: 'Security tests at all stages of the development life cycle for all applications, including mobile ones', frequency: 'Each stage', evidence_type: 'assessment_job, mobile_manifest_review, api_schema' },
    ],
  },
  {
    id: 'nepal-ncsp-2080',
    name: 'National Cyber Security Policy, 2080 (2023)',
    name_ne: 'राष्ट्रिय साइबर सुरक्षा नीति, २०८०',
    jurisdiction: 'Nepal',
    region: 'nepal',
    version: '2080 BS (2023 AD), English translation',
    status: 'informational_mapping',
    regulator_note: 'For Government of Nepal bodies and providers of critical services. IshAstra sends no report to the National Cyber Security Center.',
    provider_licensing: 'The policy calls for cyber security audit standards and auditor qualifications (Action Plan 11.16). They are not in the text read here.',
    checked: '2026-12-29',
    sources: [
      { title: 'National Cyber Security Policy, 2023 (English translation)', url: 'https://giwmscdnone.gov.np/media/pdf_upload/National%20Cyber%20Security%20Policy_English_version_dowpymd.pdf' },
      { title: 'National Cyber Security Policy, 2080 BS (Nepali)', url: 'https://www.nta.gov.np/uploads/contents/NationalCyberSecurityPolicy2080.pdf' },
    ],
    controls: [
      { id: 'NCSP-11-9', clause: 'Action Plan 11.9', title: 'Critical infrastructure risk assessment, mitigation and incident response plans formulated and used', frequency: 'Regular', evidence_type: 'policy_review' },
      { id: 'NCSP-11-18', clause: 'Action Plan 11.18', title: 'Encryption used while data is exchanged between information systems and services', frequency: 'Regular', evidence_type: 'assessment_job' },
      { id: 'NCSP-11-29', clause: 'Action Plan 11.29', title: 'Public agencies include information security policies in their business plans', frequency: 'Annual', evidence_type: 'policy_review' },
      { id: 'NCSP-11-31', clause: 'Action Plan 11.31', title: 'Public bodies and entities that hold critical data undergo periodic cyber security assessments', frequency: 'Regular', evidence_type: 'assessment_job' },
      { id: 'NCSP-11-33', clause: 'Action Plan 11.33', title: 'Cyber attacks, data loss, damage or theft reported to the National Cyber Security Center', frequency: 'Each incident', evidence_type: 'report_to_regulator' },
      { id: 'NCSP-11-39', clause: 'Action Plan 11.39', title: 'Regular security audit of hardware, software and networks used by public and service-providing entities', frequency: 'Regular', evidence_type: 'assessment_job, signed_evidence_bundle' },
      { id: 'NCSP-11-41', clause: 'Action Plan 11.41', title: 'Ethical hacking promoted to improve information systems', frequency: 'Regular', evidence_type: 'assessment_job, reviewer_attestation' },
    ],
  },
  {
    id: 'ncsc-gov-advisory-2081',
    name: 'NCSC Cyber Security Advisory for Government Systems',
    name_ne: 'राष्ट्रिय साइबर सुरक्षा केन्द्र — सरकारी सूचना प्रविधि प्रणाली साइबर सुरक्षा Advisory',
    jurisdiction: 'Nepal',
    region: 'nepal',
    version: '2081/10/08 BS (21 January 2025)',
    status: 'informational_mapping',
    regulator_note: 'For Government of Nepal offices. Issued by the National Cyber Security Center, Ministry of Communication and Information Technology. IshAstra sends no report to the Center.',
    provider_licensing: 'The advisory names no licence rule for security audits.',
    checked: '2026-12-29',
    sources: [
      { title: 'NCSC Cyber Security Advisory for Government Information Systems, 2081/10/08 (Nepali)', url: 'https://giwmscdnone.gov.np/media/pdf_upload/pdf_upload/Advisory-10-8-Final_zch60ek_gjsprss_pgbawtl.pdf' },
      { title: 'National Cyber Security Center', url: 'https://ncsc.gov.np/' },
    ],
    controls: [
      { id: 'NCSC-GOV-A1', clause: 'Advisory A.1', title: 'Government website kept updated, a security framework in place, a security audit done and found problems fixed quickly', frequency: 'Regular', evidence_type: 'assessment_job, findings_remediation' },
      { id: 'NCSC-GOV-A4', clause: 'Advisory A.4', title: 'Regular scan and update or patch of operating systems, databases, application libraries, network and security devices and servers', frequency: 'Regular', evidence_type: 'assessment_job' },
      { id: 'NCSC-GOV-A7', clause: 'Advisory A.7', title: 'Security testing at every stage of a new information system, before it is put into use', frequency: 'Before each deployment', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'NCSC-GOV-A8', clause: 'Advisory A.8', title: 'At least one security audit every year and audit logs kept for the systems in use', frequency: 'Annual', evidence_type: 'assessment_job, signed_evidence_bundle, system_audit_log_review' },
      { id: 'NCSC-GOV-A10', clause: 'Advisory A.10', title: 'Multi-factor authentication promoted for email and other information systems', frequency: 'Regular', evidence_type: 'system_mfa_review' },
      { id: 'NCSC-GOV-A14', clause: 'Advisory A.14', title: 'System and server logs enabled and actions monitored, with alerting', frequency: 'Regular', evidence_type: 'system_audit_log_review' },
      { id: 'NCSC-GOV-A18', clause: 'Advisory A.18', title: 'SSL/TLS certificate installed on websites and applications', frequency: 'Regular', evidence_type: 'assessment_job' },
      { id: 'NCSC-GOV-C4', clause: 'Advisory C.4', title: 'Multi-factor authentication required to reach systems that hold sensitive data', frequency: 'Regular', evidence_type: 'system_mfa_review' },
      { id: 'NCSC-GOV-C6', clause: 'Advisory C.6', title: 'Default passwords changed immediately on every system', frequency: 'Regular', evidence_type: 'configuration_review' },
    ],
  },
  {
    id: 'mas-trm',
    name: 'MAS TRM Guidelines',
    name_ne: 'सिंगापुर MAS TRM मार्गनिर्देशन',
    jurisdiction: 'Singapore',
    region: 'asia',
    version: 'January 2021',
    status: 'regional_mapping',
    regulator_note: 'For financial institutions supervised by the Monetary Authority of Singapore.',
    provider_licensing: 'Providers of penetration testing services need a licence from the Cybersecurity Services Regulation Office (CSRO).',
    checked: '2026-12-24',
    sources: [
      { title: 'MAS Technology Risk Management Guidelines, January 2021', url: 'https://www.mas.gov.sg/-/media/mas/regulations-and-financial-stability/regulatory-and-supervisory-framework/risk-management/trm-guidelines-18-january-2021.pdf' },
      { title: 'CSRO: questions about licences', url: 'https://www.csro.gov.sg/resources/faq/' },
    ],
    controls: [
      { id: 'MAS-13-1-1', clause: 'MAS TRM §13.1.1', title: 'Regular vulnerability assessment of IT systems, with the gaps addressed in a timely manner', frequency: 'Regular', evidence_type: 'assessment_job, findings_remediation' },
      { id: 'MAS-13-2-1', clause: 'MAS TRM §13.2.1', title: 'Blackbox and greybox penetration tests of online financial services', frequency: 'By criticality', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'MAS-13-2-4', clause: 'MAS TRM §13.2.4', title: 'Penetration test of systems on the internet at least once a year and whenever they change in a major way', frequency: 'Annual and after major changes', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'MAS-13-6-1', clause: 'MAS TRM §13.6.1', title: 'Issues are classified by severity, tracked and resolved within set times', frequency: 'After each test', evidence_type: 'findings_remediation, retest' },
    ],
  },
  {
    id: 'bnm-rmit',
    name: 'BNM Risk Management in Technology (RMiT)',
    name_ne: 'मलेशिया BNM RMiT',
    jurisdiction: 'Malaysia',
    region: 'asia',
    version: '25 September 2026',
    status: 'regional_mapping',
    regulator_note: 'For financial institutions regulated by Bank Negara Malaysia.',
    provider_licensing: 'Outside providers of penetration testing and SOC monitoring for critical infrastructure entities need a NACSA licence (P.U. (A) 221/2024; RMiT paragraph 7.3.3 for such entities).',
    checked: '2026-12-24',
    sources: [
      { title: 'BNM policy document Risk Management in Technology, BNM/RH/PD 028-98', url: 'https://www.bnm.gov.my/documents/20124/938039/pd-rmit-sep26.pdf' },
    ],
    controls: [
      { id: 'BNM-VA-Q', clause: 'RMiT Appendix 5, Part D, para 2', title: 'Quarterly vulnerability assessment of the external and internal network components of all critical systems', frequency: 'Quarterly', evidence_type: 'assessment_job' },
      { id: 'BNM-ILPT-A', clause: 'RMiT Appendix 5, Part D, para 3', title: 'Annual intelligence-led penetration test by accredited testers', frequency: 'Annual', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'BNM-PREDEP', clause: 'RMiT Appendix 5, Part D, para 4', title: 'Intelligence-led penetration test before new systems for new products or services are introduced', frequency: 'Before each introduction', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'BNM-RT-3Y', clause: 'RMiT S 11.6', title: 'Red team simulation at least once every three years', frequency: 'Every 3 years', evidence_type: 'red_team_report' },
    ],
  },
  {
    id: 'ojk-indonesia',
    name: 'OJK Circular 29/SEOJK.03/2022',
    name_ne: 'इन्डोनेसिया OJK SEOJK 29/2022',
    jurisdiction: 'Indonesia',
    region: 'asia',
    version: '2022',
    status: 'regional_mapping',
    regulator_note: 'For commercial banks supervised by OJK: cyber resilience and security.',
    provider_licensing: 'A bank may test itself or use a third party that shows its competence, for example with a certificate (section VII.5).',
    checked: '2026-12-24',
    sources: [
      { title: 'SEOJK 29/SEOJK.03/2022 (in Indonesian)', url: 'https://www.ojk.go.id/id/regulasi/Documents/Pages/Ketahanan-dan-Keamanan-Siber-Bagi-Bank-Umum/SEOJK%2029%20SEOJK.03%202022.pdf' },
    ],
    controls: [
      { id: 'OJK-VAPT', clause: 'SEOJK 29/2022, VII.2', title: 'Regular identification of vulnerabilities followed by a penetration test', frequency: 'Regular, set by the bank', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'OJK-15D', clause: 'SEOJK 29/2022, VII.4.b.1', title: 'Results of the year sent to OJK within 15 working days after the end of the year', frequency: 'Annual', evidence_type: 'signed_evidence_bundle, report_to_regulator' },
      { id: 'OJK-10D', clause: 'SEOJK 29/2022, VII.4.b.2', title: 'Results of a scenario-based test sent to OJK within 10 working days after the test', frequency: 'After each scenario test', evidence_type: 'scenario_test_report' },
    ],
  },
  {
    id: 'bsp-philippines',
    name: 'BSP Memorandum M-2024-029',
    name_ne: 'फिलिपिन्स BSP M-2024-029',
    jurisdiction: 'Philippines',
    region: 'asia',
    version: '19 September 2024',
    status: 'regional_mapping',
    regulator_note: 'For institutions supervised by Bangko Sentral ng Pilipinas that offer digital financial services.',
    provider_licensing: 'The test is performed by an independent external party.',
    checked: '2026-12-24',
    sources: [
      { title: 'BSP Memorandum M-2024-029', url: 'https://www.bsp.gov.ph/Regulations/Issuances/2024/M-2024-029.pdf' },
    ],
    controls: [
      { id: 'BSP-VAPT-A', clause: 'M-2024-029, item 6', title: 'Annual vulnerability assessment and penetration test by an independent external party', frequency: 'Annual', evidence_type: 'assessment_job, reviewer_attestation' },
    ],
  },
  {
    id: 'bot-thailand',
    name: 'Bank of Thailand Notification SorKorChor 5/2566',
    name_ne: 'थाइल्याण्ड BOT SorKorChor 5/2566',
    jurisdiction: 'Thailand',
    region: 'asia',
    version: '16 October 2023',
    status: 'regional_mapping',
    regulator_note: 'For financial institutions and specialised financial institutions: IT risk.',
    provider_licensing: 'The penetration test is done by independent internal or external experts (Attachment 2, 6.7).',
    checked: '2026-12-24',
    sources: [
      { title: 'BOT Notification SorKorChor 5/2566 with guideline (in Thai)', url: 'https://www.bot.or.th/content/dam/bot/fipcs/documents/FOG/2566/ThaiPDF/25660202.pdf' },
    ],
    controls: [
      { id: 'BOT-VA', clause: 'SorKorChor 5/2566, Attachment 2, 6.6', title: 'Vulnerability assessment of all systems by risk; of critical systems at least once a year and after significant changes', frequency: 'Annual and after significant changes', evidence_type: 'assessment_job' },
      { id: 'BOT-PT', clause: 'SorKorChor 5/2566, Attachment 2, 6.7', title: 'Independent penetration test of internet-facing systems at least once a year and after significant changes', frequency: 'Annual and after significant changes', evidence_type: 'assessment_job, reviewer_attestation' },
    ],
  },
  {
    id: 'india-rbi-certin-sebi',
    name: 'India: RBI, CERT-In and SEBI',
    name_ne: 'भारत RBI / CERT-In / SEBI',
    jurisdiction: 'India',
    region: 'asia',
    version: 'RBI 2023 and 2026, CERT-In 2022, SEBI CSCRF',
    status: 'regional_mapping',
    regulator_note: 'Each row applies only to the entities of that regulator.',
    provider_licensing: 'The yearly system audit of non-bank payment system operators is done by CERT-In empanelled auditors or by holders of CISA or DISA (RBI Directions of 5 November 2026, para 36).',
    checked: '2026-12-24',
    sources: [
      { title: 'RBI Master Direction on IT Governance, Risk, Controls and Assurance Practices, 7 November 2023', url: 'https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=12562' },
      { title: 'RBI cybersecurity directions for commercial banks, 2026', url: 'https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13643' },
      { title: 'RBI Master Directions for non-bank payment system operators, 5 November 2026', url: 'https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13751' },
      { title: 'CERT-In Directions of 28 April 2022', url: 'https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf' },
      { title: 'SEBI: questions about CSCRF, June 2025', url: 'https://www.sebi.gov.in/sebi_data/faqfiles/jun-2025/1749647139924.pdf' },
    ],
    controls: [
      { id: 'RBI-VA-HY', clause: 'RBI 2023 para 26(a); banks 2026 para 151', title: 'Vulnerability assessment of critical and customer-facing systems at least once in six months', frequency: 'Every 6 months', evidence_type: 'assessment_job' },
      { id: 'RBI-PT-A', clause: 'RBI 2023 para 26(a), (c); banks 2026 paras 151, 155', title: 'Penetration test of critical and customer-facing systems at least once in 12 months by independent experts', frequency: 'Annual', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'RBI-FIX', clause: 'RBI 2023 para 26(e); banks 2026 para 153', title: 'Identified vulnerabilities are fixed in a time-bound manner and do not come back', frequency: 'After each test', evidence_type: 'findings_remediation, retest' },
      { id: 'RBI-PSO-41', clause: 'RBI non-bank PSO 2026 para 41', title: 'Open audit observations are corrected within three months and closed only after the auditor accepts it', frequency: 'After each audit', evidence_type: 'findings_remediation, retest, reviewer_attestation' },
      { id: 'CERTIN-6H', clause: 'CERT-In Directions 2022 (ii)', title: 'Cyber incidents are reported to CERT-In within 6 hours of noticing them', frequency: 'Each incident', evidence_type: 'incident_report' },
      { id: 'SEBI-CSCRF', clause: 'SEBI CSCRF FAQ 15', title: 'Vulnerabilities found in a VAPT are closed within three months after the report', frequency: 'After each VAPT', evidence_type: 'findings_remediation, retest' },
    ],
  },
  {
    id: 'pci-dss-4',
    name: 'PCI DSS',
    name_ne: 'PCI DSS',
    jurisdiction: 'Global',
    region: 'global',
    version: 'v4.0.1',
    status: 'informational_crosswalk',
    regulator_note: 'IshAstra is not a QSA or ASV and holds no PCI certification.',
    provider_licensing: 'External scans are done by an Approved Scanning Vendor (ASV).',
    checked: '2026-12-24',
    sources: [
      { title: 'PCI DSS v4.0.1, June 2024', url: 'https://www.pcisecuritystandards.org/document_library/' },
    ],
    controls: [
      { id: 'PCI-11-3-1', clause: 'Req. 11.3.1', title: 'Internal vulnerability scans every three months, with rescans that confirm the fixes', frequency: 'Quarterly', evidence_type: 'assessment_job, findings_remediation, retest' },
      { id: 'PCI-11-3-2', clause: 'Req. 11.3.2', title: 'External vulnerability scans every three months by an ASV', frequency: 'Quarterly', evidence_type: 'asv_scan_report' },
      { id: 'PCI-11-4', clause: 'Req. 11.4.2, 11.4.3', title: 'Internal and external penetration tests every 12 months and after significant changes', frequency: 'Annual and after significant changes', evidence_type: 'assessment_job, reviewer_attestation' },
      { id: 'PCI-11-4-4', clause: 'Req. 11.4.4', title: 'Exploitable vulnerabilities are corrected and the penetration test is repeated to verify it', frequency: 'After each test', evidence_type: 'findings_remediation, retest' },
    ],
  },
  {
    id: 'iso-27001-2022',
    name: 'ISO/IEC 27001',
    name_ne: 'ISO/IEC 27001:2022',
    jurisdiction: 'Global',
    region: 'global',
    version: '2022',
    status: 'informational_crosswalk',
    regulator_note: 'IshAstra holds no ISO/IEC 27001 certificate. The standard is sold by ISO and was not read for this mapping.',
    provider_licensing: 'Certificates are issued by accredited certification bodies.',
    checked: null,
    sources: [
      { title: 'ISO/IEC 27001:2022', url: 'https://www.iso.org/standard/27001' },
    ],
    controls: [
      { id: 'ISO-A8-8', clause: 'Annex A 8.8', title: 'Management of technical vulnerabilities', frequency: 'Continuous', evidence_type: 'assessment_job, findings_remediation' },
      { id: 'ISO-A8-29', clause: 'Annex A 8.29', title: 'Security testing in development and acceptance', frequency: 'Each release', evidence_type: 'assessment_job' },
    ],
  },
  {
    id: 'soc2-type2',
    name: 'SOC 2',
    name_ne: 'SOC 2 Type II',
    jurisdiction: 'Global',
    region: 'global',
    version: 'Trust Services Criteria 2017',
    status: 'informational_crosswalk',
    regulator_note: 'There is no SOC 2 report about IshAstra. The criteria are published by the AICPA and were not read for this mapping.',
    provider_licensing: 'A SOC 2 report is issued by an independent CPA firm.',
    checked: null,
    sources: [
      { title: 'AICPA Trust Services Criteria', url: 'https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022' },
    ],
    controls: [
      { id: 'SOC2-CC7-1', clause: 'CC7.1', title: 'New vulnerabilities are detected and monitored', frequency: 'Continuous', evidence_type: 'assessment_job, findings_remediation' },
    ],
  },
  {
    id: 'nist-csf-2',
    name: 'NIST Cybersecurity Framework',
    name_ne: 'NIST CSF 2.0',
    jurisdiction: 'Global',
    region: 'global',
    version: '2.0',
    status: 'informational_crosswalk',
    regulator_note: 'A voluntary framework.',
    provider_licensing: 'None.',
    checked: '2026-12-24',
    sources: [
      { title: 'NIST CSWP 29', url: 'https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf' },
    ],
    controls: [
      { id: 'NIST-ID-RA-01', clause: 'ID.RA-01', title: 'Vulnerabilities in assets are identified, validated, and recorded', frequency: 'Continuous', evidence_type: 'assessment_job' },
      { id: 'NIST-ID-IM-02', clause: 'ID.IM-02', title: 'Improvements are identified from security tests, also those with suppliers and third parties', frequency: 'After each test', evidence_type: 'assessment_job, findings_remediation, retest' },
    ],
  },
];

export function getFrameworkById(id) {
  return COMPLIANCE_FRAMEWORKS.find((f) => f.id === id) || null;
}

function periodInDays(frequency) {
  if (/3 years/i.test(frequency)) return 1096;
  if (/annual/i.test(frequency)) return 366;
  if (/6 months/i.test(frequency)) return 184;
  return 92;
}

export const isUsableAssessment = (job) => ['completed', 'partial'].includes(job.state) && job.coverage?.ok > 0;

export function currentEvidence({ jobs = [], findings = [], reviews = [], bundles = [] }, frequency = '') {
  const days = periodInDays(frequency);
  const since = Date.now() / 1000 - days * 86400;
  const assessments = jobs.filter((j) => isUsableAssessment(j) && (j.finished_at ?? j.created_at) >= since);
  return {
    days,
    assessments,
    ranCheck: (id) => assessments.some((j) => j.coverage.adapters?.some((run) => run.adapter === id && run.state === 'ok')),
    reviewed: reviews.some((r) => r.status === 'verified' && r.exploitability_notes && r.updated_at >= since),
    exported: bundles.some((bundle) => bundle.manifest && Date.parse(bundle.manifest.generated_at) / 1000 >= since
      && assessments.some((j) => j.id === bundle.manifest.job_id)),
    retested: findings.some((f) => f.status === 'resolved' && f.fix),
    unconfirmed: findings.filter((f) => f.status === 'resolved' && !f.fix).length,
    openHigh: findings.filter((f) => isOpenFinding(f) && ['critical', 'high'].includes(f.severity)).length,
  };
}

function assessEvidence(type, current) {
  const { assessments, days, openHigh, unconfirmed } = current;
  switch (type) {
    case 'retest':
      return unconfirmed ? ['not_assessed', `${unconfirmed} finding(s) were reported as fixed, but no new check confirmed it.`]
        : current.retested ? ['passing'] : ['not_assessed', 'No fix has been confirmed by a new check yet.'];
    case 'assessment_job': case 'findings_remediation':
      if (!assessments.length) return ['not_assessed', `No assessment reached its target within the last ${days} days.`];
      return openHigh ? ['failing', `${openHigh} open critical or high finding(s) need remediation and a retest.`] : ['passing'];
    case 'mobile_manifest_review':
      return current.ranCheck('ishastra-mobile') ? ['passing'] : ['not_assessed', 'Run the mobile profile.'];
    case 'api_schema':
      return current.ranCheck('ishastra-openapi') ? ['passing'] : ['not_assessed', 'Run an API profile.'];
    case 'signed_evidence_bundle':
      return current.exported ? ['passing'] : ['not_assessed', `No evidence bundle of a current assessment was exported within the last ${days} days.`];
    case 'reviewer_attestation':
      return current.reviewed ? ['passing'] : ['pending_review', 'Waiting for the sign-off of an independent reviewer.'];
    default:
      return ['not_assessed', `Needs evidence from outside IshAstra: ${type.replaceAll('_', ' ')}.`];
  }
}

export function evaluateFrameworkCoverage(framework, context = {}) {
  const evaluatedControls = framework.controls.map((ctrl) => {
    const current = currentEvidence(context, ctrl.frequency);
    const results = ctrl.evidence_type.split(', ').map((type) => assessEvidence(type, current));
    if (!context.auditValid) results.push(['failing', 'The audit log failed its integrity check.']);
    if (!current.assessments.length) results.push(['not_assessed', `No assessment reached its target within the last ${current.days} days.`]);
    const [status, rationale] = ['failing', 'not_assessed', 'pending_review']
      .map((worst) => results.find(([found]) => found === worst)).find(Boolean)
      ?? ['passing', `All evidence for this control was recorded within the last ${current.days} days.`];
    return { ...ctrl, status, rationale };
  });

  const count = (status) => evaluatedControls.filter((c) => c.status === status).length;
  return {
    ...framework,
    controls: evaluatedControls.length,
    passing: count('passing'),
    failing: count('failing'),
    pending: count('pending_review'),
    not_assessed: count('not_assessed'),
    coverage: Math.round((count('passing') / evaluatedControls.length) * 100),
    control_details: evaluatedControls,
  };
}

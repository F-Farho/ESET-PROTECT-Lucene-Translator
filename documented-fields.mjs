export const documentedFields = {
 "user.name": {
  "type": "keyword",
  "values": []
 },
 "@timestamp": {
  "type": "date",
  "values": []
 },
 "agent.build.original": {
  "type": "keyword",
  "values": []
 },
 "agent.type": {
  "type": "keyword",
  "values": [
   "endpoint-security",
   "endpoint-detection-response"
  ]
 },
 "agent.version": {
  "type": "keyword",
  "values": []
 },
 "cloud.instance.id": {
  "type": "keyword",
  "values": []
 },
 "cloud.provider": {
  "type": "keyword",
  "values": [
   "azure",
   "aws",
   "gcp"
  ]
 },
 "destination.address": {
  "type": "keyword",
  "values": []
 },
 "destination.ip": {
  "type": "ip",
  "values": []
 },
 "destination.mac": {
  "type": "keyword",
  "values": []
 },
 "destination.port": {
  "type": "long",
  "values": []
 },
 "device.manufacturer": {
  "type": "keyword",
  "values": []
 },
 "device.model.identifier": {
  "type": "keyword",
  "values": []
 },
 "device.serial_number": {
  "type": "keyword",
  "values": []
 },
 "dll.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "dll.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "dll.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "dll.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "dll.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "dll.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "dll.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "dll.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "dll.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "dll.name": {
  "type": "keyword",
  "values": []
 },
 "dll.path": {
  "type": "keyword",
  "values": []
 },
 "dll.pe.architecture": {
  "type": "keyword",
  "values": []
 },
 "dll.pe.company": {
  "type": "keyword",
  "values": []
 },
 "dll.pe.description": {
  "type": "keyword",
  "values": []
 },
 "dll.pe.file_version": {
  "type": "keyword",
  "values": []
 },
 "dll.pe.original_file_name": {
  "type": "keyword",
  "values": []
 },
 "dll.pe.product": {
  "type": "keyword",
  "values": []
 },
 "ecs.version": {
  "type": "keyword",
  "values": []
 },
 "email.attachments.file.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "email.attachments.file.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "email.attachments.file.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "eset.aggregated_count": {
  "type": "long",
  "values": []
 },
 "eset.correlation_id": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "eset.dll.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "eset.dll.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.file_format": {
  "type": "keyword",
  "values": [
   "elf",
   "pe",
   "macho"
  ]
 },
 "eset.dll.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.id": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.is_dynamically_linked_library": {
  "type": "boolean",
  "values": []
 },
 "eset.dll.last_nearmiss_time": {
  "type": "date",
  "values": []
 },
 "eset.dll.livegrid_findings.age_days": {
  "type": "long",
  "values": []
 },
 "eset.dll.livegrid_findings.popularity": {
  "type": "double",
  "values": []
 },
 "eset.dll.livegrid_findings.reputation": {
  "type": "double",
  "values": []
 },
 "eset.dll.name": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.packer_name": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.pe_internal_name": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.pe_is_native": {
  "type": "boolean",
  "values": []
 },
 "eset.dll.product_version": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.sfx_name": {
  "type": "keyword",
  "values": []
 },
 "eset.dll.size": {
  "type": "long",
  "values": []
 },
 "eset.dll.whitelist_type": {
  "type": "keyword",
  "values": [
   "threat-scanner",
   "livegrid",
   "certificate"
  ]
 },
 "eset.epc_instance.id": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "eset.executable.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "eset.executable.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.file_format": {
  "type": "keyword",
  "values": [
   "elf",
   "pe",
   "macho"
  ]
 },
 "eset.executable.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.id": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.is_dynamically_linked_library": {
  "type": "boolean",
  "values": []
 },
 "eset.executable.last_nearmiss_time": {
  "type": "date",
  "values": []
 },
 "eset.executable.livegrid_findings.age_days": {
  "type": "long",
  "values": []
 },
 "eset.executable.livegrid_findings.popularity": {
  "type": "double",
  "values": []
 },
 "eset.executable.livegrid_findings.reputation": {
  "type": "double",
  "values": []
 },
 "eset.executable.name": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.packer_name": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.pe_internal_name": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.pe_is_native": {
  "type": "boolean",
  "values": []
 },
 "eset.executable.product_version": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.sfx_name": {
  "type": "keyword",
  "values": []
 },
 "eset.executable.size": {
  "type": "long",
  "values": []
 },
 "eset.executable.whitelist_type": {
  "type": "keyword",
  "values": [
   "threat-scanner",
   "livegrid",
   "certificate"
  ]
 },
 "eset.file.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "eset.file.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "eset.file.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "eset.file.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "eset.file.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "eset.file.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.file.file_format": {
  "type": "keyword",
  "values": [
   "elf",
   "pe",
   "macho"
  ]
 },
 "eset.file.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "eset.file.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.file.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "eset.file.id": {
  "type": "keyword",
  "values": []
 },
 "eset.file.is_dynamically_linked_library": {
  "type": "boolean",
  "values": []
 },
 "eset.file.last_nearmiss_time": {
  "type": "date",
  "values": []
 },
 "eset.file.livegrid_findings.age_days": {
  "type": "long",
  "values": []
 },
 "eset.file.livegrid_findings.popularity": {
  "type": "double",
  "values": []
 },
 "eset.file.livegrid_findings.reputation": {
  "type": "double",
  "values": []
 },
 "eset.file.name": {
  "type": "keyword",
  "values": []
 },
 "eset.file.packer_name": {
  "type": "keyword",
  "values": []
 },
 "eset.file.pe_internal_name": {
  "type": "keyword",
  "values": []
 },
 "eset.file.pe_is_native": {
  "type": "boolean",
  "values": []
 },
 "eset.file.product_version": {
  "type": "keyword",
  "values": []
 },
 "eset.file.sfx_name": {
  "type": "keyword",
  "values": []
 },
 "eset.file.size": {
  "type": "long",
  "values": []
 },
 "eset.file.whitelist_type": {
  "type": "keyword",
  "values": [
   "threat-scanner",
   "livegrid",
   "certificate"
  ]
 },
 "eset.file_block_source": {
  "type": "keyword",
  "values": [
   "sandbox",
   "edr"
  ]
 },
 "eset.handling_status": {
  "type": "keyword",
  "values": [
   "mitigated",
   "remediated",
   "unhandled"
  ]
 },
 "eset.host.group_path": {
  "type": "keyword",
  "values": []
 },
 "eset.host.id": {
  "type": "keyword",
  "values": []
 },
 "eset.host.network_isolated": {
  "type": "boolean",
  "values": []
 },
 "eset.network_communication_category": {
  "type": "keyword",
  "values": [
   "network_threat",
   "security_vulnerability_exploit",
   "suspected_botnet",
   "suspicious_network_detection",
   "tcp_port_scan",
   "udp_port_scan"
  ]
 },
 "eset.object_uri": {
  "type": "wildcard",
  "values": []
 },
 "eset.object_uri.text": {
  "type": "match_only_text",
  "values": []
 },
 "eset.process.ancestors.end": {
  "type": "date",
  "values": []
 },
 "eset.process.ancestors.id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.ancestors.integrity_level": {
  "type": "keyword",
  "values": [
   "untrusted",
   "low",
   "medium",
   "high",
   "system",
   "protected"
  ]
 },
 "eset.process.ancestors.name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.ancestors.pid": {
  "type": "long",
  "values": []
 },
 "eset.process.ancestors.start": {
  "type": "date",
  "values": []
 },
 "eset.process.ancestors.subprocesses_count": {
  "type": "long",
  "values": []
 },
 "eset.process.ancestors.terminated": {
  "type": "boolean",
  "values": []
 },
 "eset.process.children.end": {
  "type": "date",
  "values": []
 },
 "eset.process.children.id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.children.integrity_level": {
  "type": "keyword",
  "values": [
   "untrusted",
   "low",
   "medium",
   "high",
   "system",
   "protected"
  ]
 },
 "eset.process.children.name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.children.pid": {
  "type": "long",
  "values": []
 },
 "eset.process.children.start": {
  "type": "date",
  "values": []
 },
 "eset.process.children.subprocess_count": {
  "type": "long",
  "values": []
 },
 "eset.process.children.terminated": {
  "type": "boolean",
  "values": []
 },
 "eset.process.dns_query_count": {
  "type": "long",
  "values": []
 },
 "eset.process.dropped_executable_count": {
  "type": "long",
  "values": []
 },
 "eset.process.executable.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "eset.process.executable.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "eset.process.executable.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.file_format": {
  "type": "keyword",
  "values": [
   "elf",
   "pe",
   "macho"
  ]
 },
 "eset.process.executable.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.is_dynamically_linked_library": {
  "type": "boolean",
  "values": []
 },
 "eset.process.executable.last_nearmiss_time": {
  "type": "date",
  "values": []
 },
 "eset.process.executable.livegrid_findings.age_days": {
  "type": "long",
  "values": []
 },
 "eset.process.executable.livegrid_findings.popularity": {
  "type": "double",
  "values": []
 },
 "eset.process.executable.livegrid_findings.reputation": {
  "type": "double",
  "values": []
 },
 "eset.process.executable.name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.packer_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.pe_internal_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.pe_is_native": {
  "type": "boolean",
  "values": []
 },
 "eset.process.executable.product_version": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.sfx_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.executable.size": {
  "type": "long",
  "values": []
 },
 "eset.process.executable.whitelist_type": {
  "type": "keyword",
  "values": [
   "threat-scanner",
   "livegrid",
   "certificate"
  ]
 },
 "eset.process.http_request_count": {
  "type": "long",
  "values": []
 },
 "eset.process.id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.integrity_level": {
  "type": "keyword",
  "values": [
   "untrusted",
   "low",
   "medium",
   "high",
   "system",
   "protected"
  ]
 },
 "eset.process.lnk_path": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "eset.process.loaded_libraries.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "eset.process.loaded_libraries.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.file_format": {
  "type": "keyword",
  "values": [
   "elf",
   "pe",
   "macho"
  ]
 },
 "eset.process.loaded_libraries.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.is_dynamically_linked_library": {
  "type": "boolean",
  "values": []
 },
 "eset.process.loaded_libraries.last_nearmiss_time": {
  "type": "date",
  "values": []
 },
 "eset.process.loaded_libraries.livegrid_findings.age_days": {
  "type": "long",
  "values": []
 },
 "eset.process.loaded_libraries.livegrid_findings.popularity": {
  "type": "double",
  "values": []
 },
 "eset.process.loaded_libraries.livegrid_findings.reputation": {
  "type": "double",
  "values": []
 },
 "eset.process.loaded_libraries.name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.packer_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.pe_internal_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.pe_is_native": {
  "type": "boolean",
  "values": []
 },
 "eset.process.loaded_libraries.product_version": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.sfx_name": {
  "type": "keyword",
  "values": []
 },
 "eset.process.loaded_libraries.size": {
  "type": "long",
  "values": []
 },
 "eset.process.loaded_libraries.whitelist_type": {
  "type": "keyword",
  "values": [
   "threat-scanner",
   "livegrid",
   "certificate"
  ]
 },
 "eset.process.logon_id": {
  "type": "keyword",
  "values": []
 },
 "eset.process.marked_compromised": {
  "type": "boolean",
  "values": []
 },
 "eset.process.modified_registry_count": {
  "type": "long",
  "values": []
 },
 "eset.process.network_connection_count": {
  "type": "long",
  "values": []
 },
 "eset.process.sent_bytes": {
  "type": "long",
  "values": []
 },
 "eset.process.spawned_child_process_count": {
  "type": "long",
  "values": []
 },
 "eset.process.threat_detection_performance_excluded": {
  "type": "boolean",
  "values": []
 },
 "eset.process.username": {
  "type": "keyword",
  "values": []
 },
 "eset.remediation_actions.created": {
  "type": "date",
  "values": []
 },
 "eset.remediation_actions.id": {
  "type": "keyword",
  "values": []
 },
 "eset.remediation_actions.name": {
  "type": "keyword",
  "values": [
   "BlockModule",
   "BlockParentProcessExecutable",
   "BlockProcessExecutable",
   "BlockProcessSuspiciousModules",
   "CleanAndBlockModule",
   "CleanAndBlockParentProcessExecutable",
   "CleanAndBlockProcessExecutable",
   "CleanAndBlockProcessSuspiciousModules",
   "IsolateFromNetwork",
   "KillParentProcess",
   "KillProcess",
   "LogOutUser",
   "Reboot",
   "Shutdown"
  ]
 },
 "eset.remediation_actions.outcome": {
  "type": "keyword",
  "values": []
 },
 "eset.scan.id": {
  "type": "keyword",
  "values": []
 },
 "eset.scan.scanner_version": {
  "type": "keyword",
  "values": []
 },
 "eset.severity": {
  "type": "keyword",
  "values": [
   "Informational",
   "Warning",
   "Threat"
  ]
 },
 "eset.tenant_id": {
  "type": "keyword",
  "values": []
 },
 "eset.threat_category": {
  "type": "keyword",
  "values": [
   "unspecified",
   "malware",
   "potentially_unwanted_application",
   "suspicious_application",
   "potentially_unsafe_application"
  ]
 },
 "eset.triggering_event.argument": {
  "type": "wildcard",
  "values": []
 },
 "eset.triggering_event.argument.text": {
  "type": "match_only_text",
  "values": []
 },
 "eset.triggering_event.data": {
  "type": "flattened",
  "values": []
 },
 "eset.triggering_event.id": {
  "type": "keyword",
  "values": []
 },
 "eset.triggering_event.type": {
  "type": "keyword",
  "values": [
   "ApiCalled",
   "CodeInjected",
   "DeviceConnected",
   "DnsResolved",
   "DriverLoaded",
   "DriverUnloaded",
   "ExecutableDropped",
   "FileAddedToBitsJob",
   "FileAttributesSet",
   "FileDeleted",
   "FileRead",
   "FileRenamed",
   "FileTruncated",
   "FileWritten",
   "HttpResourceRequested",
   "LibraryLoaded",
   "MultipleFilesChanged",
   "NamedPipeCreated",
   "ProcessCreated",
   "ProcessInjected",
   "ProcessOpened",
   "ProcessStartedViaWmi",
   "ProcessTerminated",
   "RegistryKeyCreated",
   "RegistryKeyDeleted",
   "RegistryKeyRenamed",
   "RegistryKeyValueChanged",
   "RegistryKeyValueDeleted",
   "ScheduledTaskCreated",
   "ScheduledTaskStarted",
   "ScriptExecuted",
   "ServiceInstalled",
   "ServiceStarted",
   "SystemApiCalled",
   "TcpIpAccepted",
   "TcpIpConnected",
   "TcpIpDisconnected",
   "TcpIpProtocolIdentified",
   "UserActivated",
   "UserAddedToGroup",
   "UserCreated",
   "UserDisabled",
   "UserLoggedin",
   "UserLoggedout",
   "UserRemoved",
   "UserRemovedFromGroup",
   "VirtualDiskMounted",
   "VolumeShadowCopyDeleted",
   "WmiPersistenceSetup",
   "WmiQueryExecuted"
  ]
 },
 "eset.web_threat_category": {
  "type": "keyword",
  "values": [
   "unspecified",
   "malware_domain",
   "malware_ip",
   "phishing",
   "potentially_unwanted_content",
   "spoofed_dns_entry"
  ]
 },
 "eset.process.modified_file_count": {
  "type": "long",
  "values": []
 },
 "eset_metadata.correlation_id": {
  "type": "keyword",
  "values": []
 },
 "eset_metadata.routing.region": {
  "type": "keyword",
  "values": []
 },
 "eset_metadata.routing.tenant_id": {
  "type": "keyword",
  "values": []
 },
 "eset_metadata.severity_level": {
  "type": "keyword",
  "values": [
   "Informational",
   "Warning",
   "Threat"
  ]
 },
 "event.action": {
  "type": "keyword",
  "values": [
   "rule-triggered",
   "connection-terminated",
   "file-blocked",
   "file-deleted",
   "file-cleaned",
   "file-marked-for-deletion",
   "part-of-deleted-object",
   "retained",
   "exploit-blocked",
   "ransomware-blocked"
  ]
 },
 "event.category": {
  "type": "keyword",
  "values": [
   "api",
   "authentication",
   "configuration",
   "database",
   "driver",
   "email",
   "file",
   "host",
   "iam",
   "intrusion_detection",
   "library",
   "malware",
   "network",
   "package",
   "process",
   "registry",
   "session",
   "threat",
   "vulnerability",
   "web"
  ]
 },
 "event.created": {
  "type": "date",
  "values": []
 },
 "event.dataset": {
  "type": "keyword",
  "values": [
   "eset.antivirus",
   "eset.firewall",
   "eset.hips",
   "eset.blockedfile",
   "eset.blockedurl",
   "eset.rule"
  ]
 },
 "event.id": {
  "type": "keyword",
  "values": []
 },
 "event.ingested": {
  "type": "date",
  "values": []
 },
 "event.kind": {
  "type": "keyword",
  "values": [
   "alert",
   "event"
  ]
 },
 "event.module": {
  "type": "keyword",
  "values": [
   "eset"
  ]
 },
 "event.outcome": {
  "type": "keyword",
  "values": [
   "failure",
   "success",
   "unknown"
  ]
 },
 "event.provider": {
  "type": "keyword",
  "values": []
 },
 "event.reason": {
  "type": "keyword",
  "values": []
 },
 "event.risk_score": {
  "type": "float",
  "values": []
 },
 "event.severity": {
  "type": "long",
  "values": []
 },
 "event.type": {
  "type": "keyword",
  "values": [
   "access",
   "admin",
   "allowed",
   "change",
   "connection",
   "creation",
   "deletion",
   "denied",
   "device",
   "end",
   "error",
   "group",
   "indicator",
   "info",
   "installation",
   "protocol",
   "start",
   "user"
  ]
 },
 "file.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "file.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "file.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "file.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "file.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "file.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "file.directory": {
  "type": "keyword",
  "values": []
 },
 "file.extension": {
  "type": "keyword",
  "values": []
 },
 "file.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "file.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "file.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "file.name": {
  "type": "keyword",
  "values": []
 },
 "file.path": {
  "type": "keyword",
  "values": []
 },
 "file.pe.architecture": {
  "type": "keyword",
  "values": []
 },
 "file.pe.company": {
  "type": "keyword",
  "values": []
 },
 "file.pe.description": {
  "type": "keyword",
  "values": []
 },
 "file.pe.file_version": {
  "type": "keyword",
  "values": []
 },
 "file.pe.original_file_name": {
  "type": "keyword",
  "values": []
 },
 "file.pe.product": {
  "type": "keyword",
  "values": []
 },
 "file.type": {
  "type": "keyword",
  "values": [
   "file",
   "directory",
   "symlink"
  ]
 },
 "host.architecture": {
  "type": "keyword",
  "values": []
 },
 "host.domain": {
  "type": "keyword",
  "values": []
 },
 "host.hostname": {
  "type": "keyword",
  "values": []
 },
 "host.id": {
  "type": "keyword",
  "values": []
 },
 "host.ip": {
  "type": "ip",
  "values": []
 },
 "host.mac": {
  "type": "keyword",
  "values": []
 },
 "host.name": {
  "type": "keyword",
  "values": []
 },
 "host.os.name": {
  "type": "keyword",
  "values": []
 },
 "host.os.name.text": {
  "type": "match_only_text",
  "values": []
 },
 "host.os.type": {
  "type": "keyword",
  "values": [
   "windows",
   "linux",
   "macos",
   "ios",
   "android"
  ]
 },
 "host.os.version": {
  "type": "keyword",
  "values": []
 },
 "host.type": {
  "type": "keyword",
  "values": [
   "workstation",
   "server",
   "mobile"
  ]
 },
 "network.community_id": {
  "type": "keyword",
  "values": []
 },
 "network.direction": {
  "type": "keyword",
  "values": [
   "ingress",
   "egress"
  ]
 },
 "network.iana_number": {
  "type": "keyword",
  "values": []
 },
 "network.protocol": {
  "type": "keyword",
  "values": []
 },
 "network.transport": {
  "type": "keyword",
  "values": []
 },
 "network.type": {
  "type": "keyword",
  "values": []
 },
 "process.args": {
  "type": "keyword",
  "values": []
 },
 "process.args_count": {
  "type": "long",
  "values": []
 },
 "process.code_signature.exists": {
  "type": "boolean",
  "values": []
 },
 "process.code_signature.signing_id": {
  "type": "keyword",
  "values": []
 },
 "process.code_signature.status": {
  "type": "keyword",
  "values": [
   "trusted",
   "valid",
   "adhoc",
   "none",
   "invalid",
   "unknown",
   "present"
  ]
 },
 "process.code_signature.subject_name": {
  "type": "keyword",
  "values": []
 },
 "process.code_signature.team_id": {
  "type": "keyword",
  "values": []
 },
 "process.code_signature.thumbprint_sha1": {
  "type": "keyword",
  "values": []
 },
 "process.command_line": {
  "type": "wildcard",
  "values": []
 },
 "process.command_line.text": {
  "type": "match_only_text",
  "values": []
 },
 "process.end": {
  "type": "date",
  "values": []
 },
 "process.entity_id": {
  "type": "keyword",
  "values": []
 },
 "process.executable": {
  "type": "keyword",
  "values": []
 },
 "process.executable.text": {
  "type": "match_only_text",
  "values": []
 },
 "process.hash.md5": {
  "type": "keyword",
  "values": []
 },
 "process.hash.sha1": {
  "type": "keyword",
  "values": []
 },
 "process.hash.sha256": {
  "type": "keyword",
  "values": []
 },
 "process.name": {
  "type": "keyword",
  "values": []
 },
 "process.parent.args": {
  "type": "keyword",
  "values": []
 },
 "process.parent.args_count": {
  "type": "long",
  "values": []
 },
 "process.parent.command_line": {
  "type": "wildcard",
  "values": []
 },
 "process.parent.command_line.text": {
  "type": "match_only_text",
  "values": []
 },
 "process.parent.end": {
  "type": "date",
  "values": []
 },
 "process.parent.entity_id": {
  "type": "keyword",
  "values": []
 },
 "process.parent.executable": {
  "type": "keyword",
  "values": []
 },
 "process.parent.executable.text": {
  "type": "match_only_text",
  "values": []
 },
 "process.parent.name": {
  "type": "keyword",
  "values": []
 },
 "process.parent.pid": {
  "type": "long",
  "values": []
 },
 "process.parent.start": {
  "type": "date",
  "values": []
 },
 "process.pe.architecture": {
  "type": "keyword",
  "values": []
 },
 "process.pe.company": {
  "type": "keyword",
  "values": []
 },
 "process.pe.description": {
  "type": "keyword",
  "values": []
 },
 "process.pe.file_version": {
  "type": "keyword",
  "values": []
 },
 "process.pe.original_file_name": {
  "type": "keyword",
  "values": []
 },
 "process.pe.product": {
  "type": "keyword",
  "values": []
 },
 "process.pid": {
  "type": "long",
  "values": []
 },
 "process.start": {
  "type": "date",
  "values": []
 },
 "process.user.domain": {
  "type": "keyword",
  "values": []
 },
 "process.user.id": {
  "type": "keyword",
  "values": []
 },
 "process.user.name": {
  "type": "keyword",
  "values": []
 },
 "registry.hive": {
  "type": "keyword",
  "values": []
 },
 "registry.key": {
  "type": "keyword",
  "values": []
 },
 "registry.path": {
  "type": "keyword",
  "values": []
 },
 "registry.value": {
  "type": "keyword",
  "values": []
 },
 "related.hash": {
  "type": "keyword",
  "values": []
 },
 "related.hosts": {
  "type": "keyword",
  "values": []
 },
 "related.ip": {
  "type": "ip",
  "values": []
 },
 "related.user": {
  "type": "keyword",
  "values": []
 },
 "rule.author": {
  "type": "keyword",
  "values": []
 },
 "rule.category": {
  "type": "keyword",
  "values": []
 },
 "rule.description": {
  "type": "keyword",
  "values": []
 },
 "rule.id": {
  "type": "keyword",
  "values": []
 },
 "rule.name": {
  "type": "keyword",
  "values": []
 },
 "rule.uuid": {
  "type": "keyword",
  "values": []
 },
 "source.address": {
  "type": "keyword",
  "values": []
 },
 "source.ip": {
  "type": "ip",
  "values": []
 },
 "source.mac": {
  "type": "keyword",
  "values": []
 },
 "source.port": {
  "type": "long",
  "values": []
 },
 "url.domain": {
  "type": "keyword",
  "values": []
 },
 "url.extension": {
  "type": "keyword",
  "values": []
 },
 "url.full": {
  "type": "wildcard",
  "values": []
 },
 "url.full.text": {
  "type": "match_only_text",
  "values": []
 },
 "url.original": {
  "type": "wildcard",
  "values": []
 },
 "url.original.text": {
  "type": "match_only_text",
  "values": []
 },
 "url.path": {
  "type": "wildcard",
  "values": []
 },
 "url.scheme": {
  "type": "keyword",
  "values": []
 },
 "volume.device_type": {
  "type": "keyword",
  "values": [
   "CD-ROM File System",
   "Disk File System",
   "Network File System"
  ]
 },
 "volume.dos_name": {
  "type": "keyword",
  "values": []
 },
 "volume.file_system_type": {
  "type": "keyword",
  "values": []
 },
 "volume.removable": {
  "type": "boolean",
  "values": []
 },
 "volume.size": {
  "type": "long",
  "values": []
 }
};

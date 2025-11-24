"""
MITRE ATT&CK Mapper
Maps network activities to MITRE ATT&CK techniques
"""

import pandas as pd
import numpy as np
import yaml
import logging
from typing import Dict, List

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class MITREMapper:
    """Map network activities to MITRE ATT&CK framework"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize MITRE mapper"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.techniques = self.config['mitre']['techniques']
        self.confidence_threshold = self.config['mitre']['confidence_threshold']
    
    def map_c2_http(self, log: pd.Series) -> Dict:
        """Detect C2 over HTTP (T1071.001)"""
        confidence = 0.0
        
        if log['protocol'] == 'HTTP':
            confidence += 0.3
            
            # Suspicious ports
            if log['dst_port'] in [8080, 8888, 9000]:
                confidence += 0.2
            
            # Regular beaconing pattern (small data transfers)
            if 200 <= log['bytes'] <= 2000:
                confidence += 0.2
            
            # High frequency connections
            if log.get('src_ip_frequency', 0) > 100:
                confidence += 0.15
            
            # Long duration connections
            if log.get('duration', 0) > 30:
                confidence += 0.15
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1071.001',
                'technique_name': 'Application Layer Protocol: Web Protocols',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_dns_tunneling(self, log: pd.Series) -> Dict:
        """Detect DNS Tunneling (T1071.004)"""
        confidence = 0.0
        
        if log['protocol'] == 'DNS':
            confidence += 0.3
            
            # Unusually large DNS queries
            if log['bytes'] > 1000:
                confidence += 0.4
            
            # High packet count
            if log.get('packet_count', 0) > 10:
                confidence += 0.2
            
            # High frequency
            if log.get('dst_ip_frequency', 0) > 50:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1071.004',
                'technique_name': 'Application Layer Protocol: DNS',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_exfiltration_http(self, log: pd.Series) -> Dict:
        """Detect HTTP Exfiltration (T1041)"""
        confidence = 0.0
        
        if log['protocol'] in ['HTTP', 'HTTPS']:
            # Large outbound data transfer
            if log['bytes'] > 10000:
                confidence += 0.5
            
            # Internal to external
            if log.get('is_internal_to_external', 0) == 1:
                confidence += 0.2
            
            # High byte rate
            if log.get('byte_rate', 0) > 1000:
                confidence += 0.2
            
            # Unusual time (night hours)
            if log.get('time_hour', 12) in range(0, 6):
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1041',
                'technique_name': 'Exfiltration Over C2 Channel',
                'tactic': 'Exfiltration',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_port_scanning(self, log: pd.Series) -> Dict:
        """Detect Port Scanning (T1046)"""
        confidence = 0.0
        
        # Multiple unique destinations from same source
        if log.get('unique_dst_per_src', 0) > 20:
            confidence += 0.4
        
        # TCP SYN packets
        if log.get('flags', '') == 'SYN':
            confidence += 0.3
        
        # Small packet sizes
        if log['bytes'] < 100:
            confidence += 0.2
        
        # Short duration
        if log.get('duration', 0) < 1:
            confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1046',
                'technique_name': 'Network Service Scanning',
                'tactic': 'Discovery',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_brute_force(self, log: pd.Series) -> Dict:
        """Detect Brute Force (T1110)"""
        confidence = 0.0
        
        # SSH or RDP
        if log.get('dst_port', 0) in [22, 3389]:
            confidence += 0.3
            
            # High frequency to same destination
            if log.get('dst_ip_frequency', 0) > 50:
                confidence += 0.4
            
            # External to internal
            if log.get('is_external_to_internal', 0) == 1:
                confidence += 0.2
            
            # Short connections
            if log.get('duration', 0) < 5:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1110',
                'technique_name': 'Brute Force',
                'tactic': 'Credential Access',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_lateral_movement_smb(self, log: pd.Series) -> Dict:
        """Detect SMB Lateral Movement (T1021.002)"""
        confidence = 0.0
        
        if log.get('dst_port', 0) == 445:
            confidence += 0.4
            
            # Internal to internal
            if log.get('src_is_internal', 0) == 1 and log.get('dst_is_internal', 0) == 1:
                confidence += 0.3
            
            # Significant data transfer
            if log['bytes'] > 1000:
                confidence += 0.2
            
            # Multiple connections
            if log.get('unique_dst_per_src', 0) > 5:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1021.002',
                'technique_name': 'Remote Services: SMB/Windows Admin Shares',
                'tactic': 'Lateral Movement',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_icmp_tunnel(self, log: pd.Series) -> Dict:
        """Detect ICMP Tunneling (T1095)"""
        confidence = 0.0
        
        if log['protocol'] == 'ICMP':
            confidence += 0.3
            
            # Unusually large ICMP packets
            if log['bytes'] > 500:
                confidence += 0.4
            
            # High packet count
            if log.get('packet_count', 0) > 10:
                confidence += 0.2
            
            # Regular pattern
            if log.get('src_ip_frequency', 0) > 20:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1095',
                'technique_name': 'Non-Application Layer Protocol',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_rdp_lateral_movement(self, log: pd.Series) -> Dict:
        """Detect RDP Lateral Movement (T1021.001)"""
        confidence = 0.0
        
        if log.get('dst_port', 0) == 3389:
            confidence += 0.4
            
            # Internal to internal
            if log.get('src_is_internal', 0) == 1 and log.get('dst_is_internal', 0) == 1:
                confidence += 0.3
            
            # Multiple destinations
            if log.get('unique_dst_per_src', 0) > 3:
                confidence += 0.2
            
            # Unusual time
            if log.get('time_hour', 12) in range(0, 6) or log.get('time_hour', 12) in range(22, 24):
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1021.001',
                'technique_name': 'Remote Services: Remote Desktop Protocol',
                'tactic': 'Lateral Movement',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_ssh_lateral_movement(self, log: pd.Series) -> Dict:
        """Detect SSH Lateral Movement (T1021.004)"""
        confidence = 0.0
        
        if log.get('dst_port', 0) == 22:
            confidence += 0.3
            
            # Internal to internal
            if log.get('src_is_internal', 0) == 1 and log.get('dst_is_internal', 0) == 1:
                confidence += 0.3
            
            # Multiple destinations
            if log.get('unique_dst_per_src', 0) > 5:
                confidence += 0.2
            
            # High frequency
            if log.get('src_ip_frequency', 0) > 30:
                confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1021.004',
                'technique_name': 'Remote Services: SSH',
                'tactic': 'Lateral Movement',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_data_encrypted_c2(self, log: pd.Series) -> Dict:
        """Detect Encrypted C2 Channel (T1573)"""
        confidence = 0.0
        
        if log['protocol'] in ['HTTPS', 'SSH']:
            # Non-standard ports for encrypted traffic
            if log.get('dst_port', 0) not in [443, 22, 8443]:
                confidence += 0.3
            
            # Regular beaconing
            if log.get('src_ip_frequency', 0) > 50:
                confidence += 0.3
            
            # Consistent packet sizes
            if 100 <= log['bytes'] <= 1000:
                confidence += 0.2
            
            # Long duration
            if log.get('duration', 0) > 60:
                confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1573',
                'technique_name': 'Encrypted Channel',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_exfiltration_dns(self, log: pd.Series) -> Dict:
        """Detect DNS Exfiltration (T1048.003)"""
        confidence = 0.0
        
        if log['protocol'] == 'DNS':
            # Large DNS responses
            if log['bytes'] > 2000:
                confidence += 0.5
            
            # High packet count
            if log.get('packet_count', 0) > 20:
                confidence += 0.2
            
            # Internal to external
            if log.get('is_internal_to_external', 0) == 1:
                confidence += 0.2
            
            # Unusual time
            if log.get('time_hour', 12) in range(0, 6):
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1048.003',
                'technique_name': 'Exfiltration Over Alternative Protocol: DNS',
                'tactic': 'Exfiltration',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_ftp_exfiltration(self, log: pd.Series) -> Dict:
        """Detect FTP Exfiltration (T1048.002)"""
        confidence = 0.0
        
        if log['protocol'] == 'FTP' and log.get('dst_port', 0) in [20, 21]:
            # Large outbound transfer
            if log['bytes'] > 5000:
                confidence += 0.5
            
            # Internal to external
            if log.get('is_internal_to_external', 0) == 1:
                confidence += 0.3
            
            # High byte rate
            if log.get('byte_rate', 0) > 500:
                confidence += 0.1
            
            # Unusual time
            if log.get('time_hour', 12) in range(0, 6):
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1048.002',
                'technique_name': 'Exfiltration Over Alternative Protocol: FTP',
                'tactic': 'Exfiltration',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_network_sniffing(self, log: pd.Series) -> Dict:
        """Detect Network Sniffing (T1040)"""
        confidence = 0.0
        
        # Promiscuous mode indicators - high packet capture rate
        if log.get('packet_count', 0) > 100:
            confidence += 0.3
            
            # Small packets (capturing headers)
            if log['bytes'] < 200:
                confidence += 0.3
            
            # Multiple unique sources
            if log.get('unique_src_per_dst', 0) > 10:
                confidence += 0.2
            
            # Internal network
            if log.get('dst_is_internal', 0) == 1:
                confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1040',
                'technique_name': 'Network Sniffing',
                'tactic': 'Credential Access',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_proxy_usage(self, log: pd.Series) -> Dict:
        """Detect Proxy Usage (T1090)"""
        confidence = 0.0
        
        # Common proxy ports
        if log.get('dst_port', 0) in [3128, 8080, 8888, 1080]:
            confidence += 0.4
            
            # High traffic volume
            if log['bytes'] > 5000:
                confidence += 0.2
            
            # Multiple destinations through proxy
            if log.get('unique_dst_per_src', 0) > 10:
                confidence += 0.2
            
            # External destination
            if log.get('is_internal_to_external', 0) == 1:
                confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1090',
                'technique_name': 'Proxy',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_exploit_public_facing(self, log: pd.Series) -> Dict:
        """Detect Exploit Public-Facing Application (T1190)"""
        confidence = 0.0
        
        # Common vulnerable service ports
        vulnerable_ports = [80, 443, 8080, 21, 22, 23, 3389, 445, 3306, 5432]
        
        if log.get('dst_port', 0) in vulnerable_ports:
            # External to internal
            if log.get('is_external_to_internal', 0) == 1:
                confidence += 0.4
            
            # Multiple attempts
            if log.get('src_ip_frequency', 0) > 20:
                confidence += 0.3
            
            # Small packets (probing)
            if log['bytes'] < 500:
                confidence += 0.2
            
            # Short duration
            if log.get('duration', 0) < 2:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1190',
                'technique_name': 'Exploit Public-Facing Application',
                'tactic': 'Initial Access',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_web_shell(self, log: pd.Series) -> Dict:
        """Detect Web Shell Activity (T1505.003)"""
        confidence = 0.0
        
        if log['protocol'] in ['HTTP', 'HTTPS']:
            # Unusual HTTP traffic patterns
            if log.get('dst_port', 0) in [80, 443, 8080]:
                # Frequent small requests
                if 100 <= log['bytes'] <= 1000:
                    confidence += 0.3
                
                # High frequency
                if log.get('dst_ip_frequency', 0) > 50:
                    confidence += 0.3
                
                # External to internal
                if log.get('is_external_to_internal', 0) == 1:
                    confidence += 0.2
                
                # Unusual time
                if log.get('time_hour', 12) in range(0, 6):
                    confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1505.003',
                'technique_name': 'Server Software Component: Web Shell',
                'tactic': 'Persistence',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_sql_injection(self, log: pd.Series) -> Dict:
        """Detect SQL Injection Attempts (T1190 variant)"""
        confidence = 0.0
        
        # Database ports
        if log.get('dst_port', 0) in [1433, 3306, 5432, 1521]:
            # External to internal
            if log.get('is_external_to_internal', 0) == 1:
                confidence += 0.4
            
            # Multiple attempts
            if log.get('src_ip_frequency', 0) > 15:
                confidence += 0.3
            
            # Moderate packet sizes
            if 200 <= log['bytes'] <= 2000:
                confidence += 0.2
            
            # Short connections
            if log.get('duration', 0) < 3:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1190',
                'technique_name': 'SQL Injection Attack',
                'tactic': 'Initial Access',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_dos_attack(self, log: pd.Series) -> Dict:
        """Detect DoS/DDoS Attack (T1498)"""
        confidence = 0.0
        
        # High packet rate
        if log.get('packet_count', 0) > 100:
            confidence += 0.3
        
        # Small packets
        if log['bytes'] < 100:
            confidence += 0.2
        
        # Very high frequency
        if log.get('dst_ip_frequency', 0) > 100:
            confidence += 0.3
        
        # SYN flood indicators
        if log.get('flags', '') == 'SYN':
            confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1498',
                'technique_name': 'Network Denial of Service',
                'tactic': 'Impact',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_arp_poisoning(self, log: pd.Series) -> Dict:
        """Detect ARP Poisoning (T1557.002)"""
        confidence = 0.0
        
        # Internal network only
        if log.get('src_is_internal', 0) == 1 and log.get('dst_is_internal', 0) == 1:
            # High frequency from single source
            if log.get('src_ip_frequency', 0) > 50:
                confidence += 0.4
            
            # Multiple unique destinations
            if log.get('unique_dst_per_src', 0) > 10:
                confidence += 0.3
            
            # Small packets
            if log['bytes'] < 100:
                confidence += 0.2
            
            # Very short duration
            if log.get('duration', 0) < 0.5:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1557.002',
                'technique_name': 'Man-in-the-Middle: ARP Cache Poisoning',
                'tactic': 'Credential Access',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_data_staged(self, log: pd.Series) -> Dict:
        """Detect Data Staging (T1074)"""
        confidence = 0.0
        
        # Internal to internal large transfers
        if log.get('src_is_internal', 0) == 1 and log.get('dst_is_internal', 0) == 1:
            # Large data transfer
            if log['bytes'] > 10000:
                confidence += 0.4
            
            # High byte rate
            if log.get('byte_rate', 0) > 1000:
                confidence += 0.3
            
            # Unusual time
            if log.get('time_hour', 12) in range(0, 6):
                confidence += 0.2
            
            # SMB or FTP
            if log.get('dst_port', 0) in [445, 21, 22]:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1074',
                'technique_name': 'Data Staged',
                'tactic': 'Collection',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_automated_collection(self, log: pd.Series) -> Dict:
        """Detect Automated Collection (T1119)"""
        confidence = 0.0
        
        # Regular, automated patterns
        if log.get('src_ip_frequency', 0) > 100:
            confidence += 0.3
            
            # Consistent packet sizes
            if 500 <= log['bytes'] <= 5000:
                confidence += 0.2
            
            # Internal network
            if log.get('src_is_internal', 0) == 1:
                confidence += 0.2
            
            # Multiple destinations
            if log.get('unique_dst_per_src', 0) > 20:
                confidence += 0.3
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1119',
                'technique_name': 'Automated Collection',
                'tactic': 'Collection',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_non_standard_port(self, log: pd.Series) -> Dict:
        """Detect Non-Standard Port Usage (T1571)"""
        confidence = 0.0
        
        standard_ports = [20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389, 3306, 5432, 8080]
        
        # Non-standard port
        if log.get('dst_port', 0) not in standard_ports and log.get('dst_port', 0) > 1024:
            confidence += 0.3
            
            # High traffic volume
            if log['bytes'] > 1000:
                confidence += 0.2
            
            # External destination
            if log.get('is_internal_to_external', 0) == 1:
                confidence += 0.3
            
            # Regular pattern
            if log.get('src_ip_frequency', 0) > 30:
                confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1571',
                'technique_name': 'Non-Standard Port',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_protocol_tunneling(self, log: pd.Series) -> Dict:
        """Detect Protocol Tunneling (T1572)"""
        confidence = 0.0
        
        # Unusual protocol/port combinations
        if log['protocol'] == 'HTTP' and log.get('dst_port', 0) not in [80, 8080]:
            confidence += 0.3
        elif log['protocol'] == 'HTTPS' and log.get('dst_port', 0) not in [443, 8443]:
            confidence += 0.3
        elif log['protocol'] == 'DNS' and log.get('dst_port', 0) != 53:
            confidence += 0.4
        
        if confidence > 0:
            # Large data transfer
            if log['bytes'] > 2000:
                confidence += 0.3
            
            # High frequency
            if log.get('src_ip_frequency', 0) > 40:
                confidence += 0.2
            
            # External destination
            if log.get('is_internal_to_external', 0) == 1:
                confidence += 0.2
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1572',
                'technique_name': 'Protocol Tunneling',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_remote_access_tools(self, log: pd.Series) -> Dict:
        """Detect Remote Access Tools (T1219)"""
        confidence = 0.0
        
        # Common RAT ports
        rat_ports = [5900, 5800, 4899, 1337, 31337, 12345, 6667]
        
        if log.get('dst_port', 0) in rat_ports:
            confidence += 0.5
            
            # External connection
            if log.get('is_external_to_internal', 0) == 1 or log.get('is_internal_to_external', 0) == 1:
                confidence += 0.3
            
            # Sustained connection
            if log.get('duration', 0) > 30:
                confidence += 0.1
            
            # Regular traffic
            if log.get('src_ip_frequency', 0) > 20:
                confidence += 0.1
        
        if confidence >= self.confidence_threshold:
            return {
                'technique_id': 'T1219',
                'technique_name': 'Remote Access Software',
                'tactic': 'Command and Control',
                'confidence': min(confidence, 1.0)
            }
        return None
    
    def map_log_to_mitre(self, log: pd.Series) -> List[Dict]:
        """Map a single log entry to MITRE ATT&CK techniques"""
        detections = []
        
        # Try all detection methods (25 techniques total)
        detection_methods = [
            # Original 7 techniques
            self.map_c2_http,
            self.map_dns_tunneling,
            self.map_exfiltration_http,
            self.map_port_scanning,
            self.map_brute_force,
            self.map_lateral_movement_smb,
            self.map_icmp_tunnel,
            # New 18 techniques
            self.map_rdp_lateral_movement,
            self.map_ssh_lateral_movement,
            self.map_data_encrypted_c2,
            self.map_exfiltration_dns,
            self.map_ftp_exfiltration,
            self.map_network_sniffing,
            self.map_proxy_usage,
            self.map_exploit_public_facing,
            self.map_web_shell,
            self.map_sql_injection,
            self.map_dos_attack,
            self.map_arp_poisoning,
            self.map_data_staged,
            self.map_automated_collection,
            self.map_non_standard_port,
            self.map_protocol_tunneling,
            self.map_remote_access_tools,
        ]
        
        for method in detection_methods:
            result = method(log)
            if result is not None:
                detections.append(result)
        
        return detections
    
    def map_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Map entire dataframe to MITRE ATT&CK"""
        logger.info("Mapping network logs to MITRE ATT&CK techniques...")
        
        mitre_mappings = []
        
        for idx, log in df.iterrows():
            detections = self.map_log_to_mitre(log)
            
            if detections:
                # Take the highest confidence detection
                best_detection = max(detections, key=lambda x: x['confidence'])
                mitre_mappings.append({
                    'index': idx,
                    'technique_id': best_detection['technique_id'],
                    'technique_name': best_detection['technique_name'],
                    'tactic': best_detection['tactic'],
                    'confidence': best_detection['confidence']
                })
            else:
                mitre_mappings.append({
                    'index': idx,
                    'technique_id': 'N/A',
                    'technique_name': 'Unclassified',
                    'tactic': 'N/A',
                    'confidence': 0.0
                })
        
        # Create mapping dataframe
        mapping_df = pd.DataFrame(mitre_mappings)
        
        # Merge with original dataframe
        df['mitre_technique_id'] = mapping_df['technique_id'].values
        df['mitre_technique_name'] = mapping_df['technique_name'].values
        df['mitre_tactic'] = mapping_df['tactic'].values
        df['mitre_confidence'] = mapping_df['confidence'].values
        
        logger.info(f"MITRE mapping complete!")
        logger.info(f"\nTechnique distribution:")
        print(df['mitre_technique_name'].value_counts())
        
        return df
    
    def get_attack_summary(self, df: pd.DataFrame) -> Dict:
        """Get summary of detected attacks"""
        summary = {
            'total_logs': len(df),
            'malicious_logs': len(df[df['label'] == 'Malicious']),
            'techniques_detected': df['mitre_technique_name'].nunique(),
            'tactics_involved': df['mitre_tactic'].nunique(),
            'technique_breakdown': df['mitre_technique_name'].value_counts().to_dict(),
            'tactic_breakdown': df['mitre_tactic'].value_counts().to_dict(),
            'avg_confidence': df[df['mitre_confidence'] > 0]['mitre_confidence'].mean()
        }
        
        return summary


def main():
    """Main execution for testing"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Map network logs to MITRE ATT&CK')
    parser.add_argument('--input', type=str, required=True, help='Input CSV file')
    parser.add_argument('--output', type=str, required=True, help='Output CSV file')
    parser.add_argument('--config', type=str, default='config.yaml', help='Configuration file')
    
    args = parser.parse_args()
    
    # Load data
    logger.info(f"Loading data from {args.input}...")
    df = pd.read_csv(args.input)
    
    # Map to MITRE
    mapper = MITREMapper(args.config)
    df_mapped = mapper.map_dataframe(df)
    
    # Get summary
    summary = mapper.get_attack_summary(df_mapped)
    logger.info(f"\nAttack Summary:")
    for key, value in summary.items():
        if not isinstance(value, dict):
            logger.info(f"  {key}: {value}")
    
    # Save
    df_mapped.to_csv(args.output, index=False)
    logger.info(f"\nMapped data saved to {args.output}")


if __name__ == "__main__":
    main()

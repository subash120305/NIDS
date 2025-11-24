"""
Advanced Network Log Generator with MITRE ATT&CK Integration
Generates realistic network traffic with embedded attack patterns
"""

import random
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import argparse
import yaml
import os
from typing import List, Dict, Tuple
import logging

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class NetworkLogGenerator:
    """Generate synthetic network logs with realistic attack patterns"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize the generator with configuration"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.protocols = ["HTTP", "HTTPS", "DNS", "FTP", "SSH", "SMTP", "TCP", "UDP", "ICMP"]
        self.common_ports = [80, 443, 53, 21, 22, 25, 8080, 3389, 445, 3306]
        self.tcp_flags = ["SYN", "ACK", "FIN", "RST", "PSH", "URG", "SYN-ACK", "FIN-ACK"]
        
        # Internal network ranges
        self.internal_networks = [
            "192.168.{}.{}",
            "10.0.{}.{}",
            "172.16.{}.{}"
        ]
        
    def random_ip(self, internal: bool = False) -> str:
        """Generate random IP address"""
        if internal:
            network = random.choice(self.internal_networks)
            return network.format(
                random.randint(0, 255),
                random.randint(1, 254)
            )
        return ".".join([str(random.randint(0, 255)) for _ in range(4)])
    
    def generate_benign_traffic(self, timestamp: datetime) -> Dict:
        """Generate normal network traffic"""
        protocol = random.choice(self.protocols)
        
        # Realistic port selection based on protocol
        if protocol == "HTTP":
            dst_port = 80
        elif protocol == "HTTPS":
            dst_port = 443
        elif protocol == "DNS":
            dst_port = 53
        elif protocol == "FTP":
            dst_port = 21
        elif protocol == "SSH":
            dst_port = 22
        elif protocol == "SMTP":
            dst_port = 25
        else:
            dst_port = random.choice(self.common_ports)
        
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=True),
            "dst_ip": self.random_ip(internal=False),
            "protocol": protocol,
            "src_port": random.randint(1024, 65535),
            "dst_port": dst_port,
            "bytes": random.randint(100, 5000),
            "packet_count": random.randint(1, 50),
            "duration": round(random.uniform(0.1, 30.0), 2),
            "flags": random.choice(self.tcp_flags) if protocol == "TCP" else "N/A",
            "label": "Benign",
            "technique_id": "N/A",
            "technique_name": "N/A",
            "tactic": "N/A"
        }
    
    def generate_c2_http(self, timestamp: datetime) -> Dict:
        """Generate Command & Control over HTTP traffic (T1071.001)"""
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=True),
            "dst_ip": self.random_ip(internal=False),
            "protocol": "HTTP",
            "src_port": random.randint(1024, 65535),
            "dst_port": random.choice([80, 8080, 8888]),
            "bytes": random.randint(200, 2000),
            "packet_count": random.randint(5, 30),
            "duration": round(random.uniform(1.0, 60.0), 2),
            "flags": "PSH-ACK",
            "label": "Malicious",
            "technique_id": "T1071.001",
            "technique_name": "Application Layer Protocol: Web Protocols",
            "tactic": "Command and Control"
        }
    
    def generate_dns_tunneling(self, timestamp: datetime) -> Dict:
        """Generate DNS Tunneling traffic (T1071.004)"""
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=True),
            "dst_ip": self.random_ip(internal=False),
            "protocol": "DNS",
            "src_port": random.randint(1024, 65535),
            "dst_port": 53,
            "bytes": random.randint(1000, 5000),  # Unusually large DNS queries
            "packet_count": random.randint(10, 100),
            "duration": round(random.uniform(0.5, 5.0), 2),
            "flags": "N/A",
            "label": "Malicious",
            "technique_id": "T1071.004",
            "technique_name": "Application Layer Protocol: DNS",
            "tactic": "Command and Control"
        }
    
    def generate_http_exfiltration(self, timestamp: datetime) -> Dict:
        """Generate HTTP Exfiltration traffic (T1041)"""
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=True),
            "dst_ip": self.random_ip(internal=False),
            "protocol": "HTTP",
            "src_port": random.randint(1024, 65535),
            "dst_port": random.choice([80, 443, 8080]),
            "bytes": random.randint(10000, 100000),  # Large outbound transfer
            "packet_count": random.randint(100, 1000),
            "duration": round(random.uniform(10.0, 300.0), 2),
            "flags": "PSH-ACK",
            "label": "Malicious",
            "technique_id": "T1041",
            "technique_name": "Exfiltration Over C2 Channel",
            "tactic": "Exfiltration"
        }
    
    def generate_port_scan(self, timestamp: datetime) -> Dict:
        """Generate Port Scanning traffic (T1046)"""
        target_ip = self.random_ip(internal=True)
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=True),
            "dst_ip": target_ip,
            "protocol": "TCP",
            "src_port": random.randint(1024, 65535),
            "dst_port": random.randint(1, 65535),  # Random port scanning
            "bytes": random.randint(40, 100),  # Small packets
            "packet_count": 1,
            "duration": round(random.uniform(0.01, 0.5), 2),
            "flags": "SYN",
            "label": "Malicious",
            "technique_id": "T1046",
            "technique_name": "Network Service Scanning",
            "tactic": "Discovery"
        }
    
    def generate_ssh_bruteforce(self, timestamp: datetime) -> Dict:
        """Generate SSH Brute Force traffic (T1110)"""
        target_ip = self.random_ip(internal=True)
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=False),
            "dst_ip": target_ip,
            "protocol": "SSH",
            "src_port": random.randint(1024, 65535),
            "dst_port": 22,
            "bytes": random.randint(100, 500),
            "packet_count": random.randint(5, 20),
            "duration": round(random.uniform(0.5, 3.0), 2),
            "flags": "SYN-ACK",
            "label": "Malicious",
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic": "Credential Access"
        }
    
    def generate_smb_lateral_movement(self, timestamp: datetime) -> Dict:
        """Generate SMB Lateral Movement traffic (T1021.002)"""
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=True),
            "dst_ip": self.random_ip(internal=True),
            "protocol": "TCP",
            "src_port": random.randint(1024, 65535),
            "dst_port": 445,  # SMB port
            "bytes": random.randint(1000, 10000),
            "packet_count": random.randint(20, 100),
            "duration": round(random.uniform(5.0, 60.0), 2),
            "flags": "PSH-ACK",
            "label": "Malicious",
            "technique_id": "T1021.002",
            "technique_name": "Remote Services: SMB/Windows Admin Shares",
            "tactic": "Lateral Movement"
        }
    
    def generate_icmp_tunnel(self, timestamp: datetime) -> Dict:
        """Generate ICMP Tunneling traffic (T1095)"""
        return {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "src_ip": self.random_ip(internal=True),
            "dst_ip": self.random_ip(internal=False),
            "protocol": "ICMP",
            "src_port": 0,
            "dst_port": 0,
            "bytes": random.randint(500, 2000),  # Unusually large ICMP
            "packet_count": random.randint(10, 50),
            "duration": round(random.uniform(1.0, 30.0), 2),
            "flags": "N/A",
            "label": "Malicious",
            "technique_id": "T1095",
            "technique_name": "Non-Application Layer Protocol",
            "tactic": "Command and Control"
        }
    
    def generate_logs(self, num_logs: int, attack_ratio: float = 0.3) -> pd.DataFrame:
        """Generate complete dataset with benign and malicious traffic"""
        logger.info(f"Generating {num_logs} network logs with {attack_ratio*100}% attack traffic...")
        
        logs = []
        start_time = datetime.now() - timedelta(days=7)
        current_time = start_time
        
        # Attack generation functions
        attack_generators = [
            self.generate_c2_http,
            self.generate_dns_tunneling,
            self.generate_http_exfiltration,
            self.generate_port_scan,
            self.generate_ssh_bruteforce,
            self.generate_smb_lateral_movement,
            self.generate_icmp_tunnel
        ]
        
        for i in range(num_logs):
            # Increment time
            current_time += timedelta(seconds=random.uniform(0.1, 10.0))
            
            # Decide if this log is an attack
            if random.random() < attack_ratio:
                # Generate attack traffic
                attack_gen = random.choice(attack_generators)
                log = attack_gen(current_time)
            else:
                # Generate benign traffic
                log = self.generate_benign_traffic(current_time)
            
            logs.append(log)
            
            if (i + 1) % 10000 == 0:
                logger.info(f"Generated {i + 1}/{num_logs} logs...")
        
        df = pd.DataFrame(logs)
        
        # Add some noise to make it more realistic
        noise_ratio = self.config['data_generation'].get('noise_ratio', 0.05)
        if noise_ratio > 0:
            num_noisy = int(len(df) * noise_ratio)
            noisy_indices = random.sample(range(len(df)), num_noisy)
            for idx in noisy_indices:
                if df.loc[idx, 'label'] == 'Benign':
                    df.loc[idx, 'label'] = 'Malicious'
                else:
                    df.loc[idx, 'label'] = 'Benign'
        
        logger.info(f"Dataset generation complete!")
        logger.info(f"Total logs: {len(df)}")
        logger.info(f"Benign: {len(df[df['label'] == 'Benign'])}")
        logger.info(f"Malicious: {len(df[df['label'] == 'Malicious'])}")
        logger.info(f"\nTechnique distribution:")
        logger.info(f"\n{df['technique_name'].value_counts()}")
        
        return df


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Generate network logs with MITRE ATT&CK patterns')
    parser.add_argument('--num-logs', type=int, default=50000, help='Number of logs to generate')
    parser.add_argument('--attack-ratio', type=float, default=0.3, help='Ratio of attack traffic (0-1)')
    parser.add_argument('--output', type=str, default='data/network_logs.csv', help='Output file path')
    parser.add_argument('--config', type=str, default='config.yaml', help='Configuration file path')
    
    args = parser.parse_args()
    
    # Create output directory
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    
    # Generate logs
    generator = NetworkLogGenerator(args.config)
    df = generator.generate_logs(args.num_logs, args.attack_ratio)
    
    # Save to CSV
    df.to_csv(args.output, index=False)
    logger.info(f"\nDataset saved to: {args.output}")
    
    # Display sample
    logger.info(f"\nSample logs:")
    print(df.head(10).to_string())


if __name__ == "__main__":
    main()

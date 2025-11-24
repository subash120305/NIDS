"""
Visualization and Reporting Module
Generates comprehensive visualizations and reports
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import json
import yaml
import argparse
import os
import logging
from datetime import datetime

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Set style
sns.set_style("darkgrid")
plt.rcParams['figure.figsize'] = (12, 8)
plt.rcParams['font.size'] = 10


class NIDSVisualizer:
    """Create visualizations for NIDS results"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize visualizer"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.output_dir = self.config['visualization']['output_dir']
        os.makedirs(self.output_dir, exist_ok=True)
    
    def plot_confusion_matrix(self, df: pd.DataFrame, output_file: str):
        """Plot confusion matrix"""
        if 'label' not in df.columns or 'predicted_label' not in df.columns:
            logger.warning("Cannot plot confusion matrix: missing labels")
            return
        
        logger.info("Generating confusion matrix...")
        
        from sklearn.metrics import confusion_matrix
        
        # Create confusion matrix
        cm = confusion_matrix(
            df['label'], 
            df['predicted_label'],
            labels=['Benign', 'Malicious']
        )
        
        # Plot
        fig, ax = plt.subplots(figsize=(10, 8))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                    xticklabels=['Benign', 'Malicious'],
                    yticklabels=['Benign', 'Malicious'],
                    cbar_kws={'label': 'Count'})
        
        plt.title('Confusion Matrix - Intrusion Detection', fontsize=16, fontweight='bold')
        plt.ylabel('True Label', fontsize=12)
        plt.xlabel('Predicted Label', fontsize=12)
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Confusion matrix saved to {output_file}")
    
    def plot_attack_timeline(self, df: pd.DataFrame, output_file: str):
        """Plot attack timeline"""
        logger.info("Generating attack timeline...")
        
        # Convert timestamp
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        # Group by hour
        df['hour'] = df['timestamp'].dt.floor('H')
        timeline = df.groupby(['hour', 'predicted_label']).size().unstack(fill_value=0)
        
        # Plot
        fig, ax = plt.subplots(figsize=(14, 6))
        
        if 'Malicious' in timeline.columns:
            ax.plot(timeline.index, timeline['Malicious'], 
                   label='Malicious', color='red', linewidth=2, marker='o')
        
        if 'Benign' in timeline.columns:
            ax.plot(timeline.index, timeline['Benign'], 
                   label='Benign', color='green', linewidth=2, marker='s', alpha=0.6)
        
        plt.title('Network Traffic Timeline', fontsize=16, fontweight='bold')
        plt.xlabel('Time', fontsize=12)
        plt.ylabel('Number of Events', fontsize=12)
        plt.legend(fontsize=11)
        plt.grid(True, alpha=0.3)
        plt.xticks(rotation=45)
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Attack timeline saved to {output_file}")
    
    def plot_mitre_heatmap(self, df: pd.DataFrame, output_file: str):
        """Plot MITRE ATT&CK heatmap"""
        if 'mitre_technique_name' not in df.columns:
            logger.warning("Cannot plot MITRE heatmap: missing MITRE data")
            return
        
        logger.info("Generating MITRE ATT&CK heatmap...")
        
        # Filter malicious traffic
        malicious_df = df[df['predicted_label'] == 'Malicious']
        
        if len(malicious_df) == 0:
            logger.warning("No malicious traffic detected")
            return
        
        # Count techniques by tactic
        technique_counts = malicious_df.groupby(['mitre_tactic', 'mitre_technique_name']).size().reset_index(name='count')
        technique_counts = technique_counts[technique_counts['mitre_tactic'] != 'N/A']
        
        if len(technique_counts) == 0:
            logger.warning("No MITRE techniques detected")
            return
        
        # Pivot for heatmap
        pivot_data = technique_counts.pivot_table(
            index='mitre_technique_name',
            columns='mitre_tactic',
            values='count',
            fill_value=0
        )
        
        # Plot
        fig, ax = plt.subplots(figsize=(12, 10))
        sns.heatmap(pivot_data, annot=True, fmt='g', cmap='YlOrRd', 
                    cbar_kws={'label': 'Occurrences'}, linewidths=0.5)
        
        plt.title('MITRE ATT&CK Technique Heatmap', fontsize=16, fontweight='bold')
        plt.xlabel('Tactic', fontsize=12)
        plt.ylabel('Technique', fontsize=12)
        plt.xticks(rotation=45, ha='right')
        plt.yticks(rotation=0)
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"MITRE heatmap saved to {output_file}")
    
    def plot_protocol_distribution(self, df: pd.DataFrame, output_file: str):
        """Plot protocol distribution"""
        logger.info("Generating protocol distribution...")
        
        # Count by protocol and label
        protocol_counts = df.groupby(['protocol', 'predicted_label']).size().unstack(fill_value=0)
        
        # Plot
        fig, ax = plt.subplots(figsize=(12, 6))
        protocol_counts.plot(kind='bar', stacked=True, ax=ax, 
                            color=['#2ecc71', '#e74c3c'], alpha=0.8)
        
        plt.title('Protocol Distribution by Classification', fontsize=16, fontweight='bold')
        plt.xlabel('Protocol', fontsize=12)
        plt.ylabel('Count', fontsize=12)
        plt.legend(title='Classification', fontsize=11)
        plt.xticks(rotation=45)
        plt.grid(True, alpha=0.3, axis='y')
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Protocol distribution saved to {output_file}")
    
    def plot_confidence_distribution(self, df: pd.DataFrame, output_file: str):
        """Plot confidence score distribution"""
        if 'confidence' not in df.columns:
            logger.warning("Cannot plot confidence distribution: missing confidence scores")
            return
        
        logger.info("Generating confidence distribution...")
        
        # Separate by prediction
        malicious_conf = df[df['predicted_label'] == 'Malicious']['confidence']
        benign_conf = df[df['predicted_label'] == 'Benign']['confidence']
        
        # Plot
        fig, ax = plt.subplots(figsize=(12, 6))
        
        if len(malicious_conf) > 0:
            ax.hist(malicious_conf, bins=50, alpha=0.7, label='Malicious', 
                   color='red', edgecolor='black')
        
        if len(benign_conf) > 0:
            ax.hist(benign_conf, bins=50, alpha=0.7, label='Benign', 
                   color='green', edgecolor='black')
        
        plt.title('Prediction Confidence Distribution', fontsize=16, fontweight='bold')
        plt.xlabel('Confidence Score', fontsize=12)
        plt.ylabel('Frequency', fontsize=12)
        plt.legend(fontsize=11)
        plt.grid(True, alpha=0.3, axis='y')
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Confidence distribution saved to {output_file}")
    
    def plot_top_attackers(self, df: pd.DataFrame, output_file: str, top_n: int = 10):
        """Plot top attacking IPs"""
        logger.info("Generating top attackers chart...")
        
        malicious_df = df[df['predicted_label'] == 'Malicious']
        
        if len(malicious_df) == 0:
            logger.warning("No malicious traffic detected")
            return
        
        # Count by source IP
        top_attackers = malicious_df['src_ip'].value_counts().head(top_n)
        
        # Plot
        fig, ax = plt.subplots(figsize=(12, 6))
        top_attackers.plot(kind='barh', ax=ax, color='#e74c3c', edgecolor='black')
        
        plt.title(f'Top {top_n} Attacking Source IPs', fontsize=16, fontweight='bold')
        plt.xlabel('Number of Malicious Events', fontsize=12)
        plt.ylabel('Source IP', fontsize=12)
        plt.grid(True, alpha=0.3, axis='x')
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Top attackers chart saved to {output_file}")
    
    def create_interactive_dashboard(self, df: pd.DataFrame, output_file: str):
        """Create interactive Plotly dashboard"""
        logger.info("Generating interactive dashboard...")
        
        # Create subplots
        fig = make_subplots(
            rows=2, cols=2,
            subplot_titles=('Detection Summary', 'Protocol Distribution', 
                          'Hourly Traffic Pattern', 'Confidence Scores'),
            specs=[[{'type': 'pie'}, {'type': 'bar'}],
                   [{'type': 'scatter'}, {'type': 'histogram'}]]
        )
        
        # 1. Detection Summary (Pie)
        detection_counts = df['predicted_label'].value_counts()
        fig.add_trace(
            go.Pie(labels=detection_counts.index, values=detection_counts.values,
                   marker=dict(colors=['#2ecc71', '#e74c3c'])),
            row=1, col=1
        )
        
        # 2. Protocol Distribution (Bar)
        protocol_counts = df.groupby(['protocol', 'predicted_label']).size().reset_index(name='count')
        for label in protocol_counts['predicted_label'].unique():
            data = protocol_counts[protocol_counts['predicted_label'] == label]
            fig.add_trace(
                go.Bar(x=data['protocol'], y=data['count'], name=label),
                row=1, col=2
            )
        
        # 3. Hourly Pattern (Scatter)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['hour'] = df['timestamp'].dt.hour
        hourly = df.groupby(['hour', 'predicted_label']).size().reset_index(name='count')
        
        for label in hourly['predicted_label'].unique():
            data = hourly[hourly['predicted_label'] == label]
            fig.add_trace(
                go.Scatter(x=data['hour'], y=data['count'], mode='lines+markers', name=label),
                row=2, col=1
            )
        
        # 4. Confidence Distribution (Histogram)
        if 'confidence' in df.columns:
            for label in df['predicted_label'].unique():
                data = df[df['predicted_label'] == label]['confidence']
                fig.add_trace(
                    go.Histogram(x=data, name=label, opacity=0.7),
                    row=2, col=2
                )
        
        # Update layout
        fig.update_layout(
            title_text="Network Intrusion Detection Dashboard",
            title_font_size=20,
            showlegend=True,
            height=800
        )
        
        # Save
        fig.write_html(output_file)
        logger.info(f"Interactive dashboard saved to {output_file}")
    
    def generate_report(self, df: pd.DataFrame, detections_file: str = None):
        """Generate complete visualization report"""
        logger.info("Generating complete visualization report...")
        
        # Create all visualizations
        self.plot_confusion_matrix(df, f"{self.output_dir}/confusion_matrix.png")
        self.plot_attack_timeline(df, f"{self.output_dir}/attack_timeline.png")
        self.plot_mitre_heatmap(df, f"{self.output_dir}/mitre_heatmap.png")
        self.plot_protocol_distribution(df, f"{self.output_dir}/protocol_distribution.png")
        self.plot_confidence_distribution(df, f"{self.output_dir}/confidence_distribution.png")
        self.plot_top_attackers(df, f"{self.output_dir}/top_attackers.png")
        self.create_interactive_dashboard(df, f"{self.output_dir}/dashboard.html")
        
        # Generate summary report
        self.generate_summary_report(df, detections_file)
        
        logger.info(f"\n✅ All visualizations saved to {self.output_dir}/")
    
    def generate_summary_report(self, df: pd.DataFrame, detections_file: str = None):
        """Generate text summary report"""
        logger.info("Generating summary report...")
        
        report_lines = []
        report_lines.append("="*80)
        report_lines.append("NETWORK INTRUSION DETECTION SYSTEM - ANALYSIS REPORT")
        report_lines.append("="*80)
        report_lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append("")
        
        # Overall statistics
        report_lines.append("OVERALL STATISTICS")
        report_lines.append("-"*80)
        report_lines.append(f"Total network logs analyzed: {len(df):,}")
        
        if 'predicted_label' in df.columns:
            malicious_count = len(df[df['predicted_label'] == 'Malicious'])
            benign_count = len(df[df['predicted_label'] == 'Benign'])
            report_lines.append(f"Malicious traffic detected: {malicious_count:,} ({malicious_count/len(df)*100:.2f}%)")
            report_lines.append(f"Benign traffic detected:    {benign_count:,} ({benign_count/len(df)*100:.2f}%)")
        
        if 'confidence' in df.columns:
            report_lines.append(f"Average confidence score:   {df['confidence'].mean():.4f}")
        
        report_lines.append("")
        
        # MITRE ATT&CK Summary
        if 'mitre_technique_name' in df.columns:
            report_lines.append("MITRE ATT&CK TECHNIQUES DETECTED")
            report_lines.append("-"*80)
            
            malicious_df = df[df['predicted_label'] == 'Malicious']
            technique_counts = malicious_df['mitre_technique_name'].value_counts()
            
            for technique, count in technique_counts.head(10).items():
                if technique != 'N/A' and technique != 'Unclassified':
                    report_lines.append(f"  {technique}: {count:,}")
            
            report_lines.append("")
        
        # Protocol Analysis
        report_lines.append("PROTOCOL DISTRIBUTION")
        report_lines.append("-"*80)
        protocol_counts = df['protocol'].value_counts()
        for protocol, count in protocol_counts.head(10).items():
            report_lines.append(f"  {protocol}: {count:,}")
        
        report_lines.append("")
        report_lines.append("="*80)
        
        # Save report
        report_file = f"{self.output_dir}/analysis_report.txt"
        with open(report_file, 'w') as f:
            f.write('\n'.join(report_lines))
        
        logger.info(f"Summary report saved to {report_file}")
        
        # Print to console
        print('\n'.join(report_lines))


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Visualize NIDS results')
    parser.add_argument('--detections', type=str, required=True, help='Detections CSV file')
    parser.add_argument('--output', type=str, default='reports/', help='Output directory')
    parser.add_argument('--config', type=str, default='config.yaml', help='Configuration file')
    
    args = parser.parse_args()
    
    # Load data
    logger.info(f"Loading detections from {args.detections}...")
    df = pd.read_csv(args.detections)
    
    # Create visualizations
    visualizer = NIDSVisualizer(args.config)
    visualizer.generate_report(df, args.detections)
    
    logger.info("\n✅ Visualization complete!")


if __name__ == "__main__":
    main()

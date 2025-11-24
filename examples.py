"""
Example Usage Script
Demonstrates various ways to use the NIDS system
"""

import pandas as pd
from data_generator import NetworkLogGenerator
from train_models import ModelTrainer
from detect_intrusions import IntrusionDetector
from visualize_results import NIDSVisualizer
from mitre_mapper import MITREMapper
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def example_1_generate_data():
    """Example 1: Generate synthetic network logs"""
    print("\n" + "="*70)
    print("EXAMPLE 1: Generating Synthetic Network Logs")
    print("="*70 + "\n")
    
    generator = NetworkLogGenerator()
    
    # Generate 1000 logs with 30% attack traffic
    df = generator.generate_logs(num_logs=1000, attack_ratio=0.3)
    
    # Save to CSV
    df.to_csv('data/example_logs.csv', index=False)
    
    print(f"\n✅ Generated {len(df)} logs")
    print(f"   Saved to: data/example_logs.csv")
    print(f"\nSample logs:")
    print(df.head())


def example_2_mitre_mapping():
    """Example 2: Map logs to MITRE ATT&CK"""
    print("\n" + "="*70)
    print("EXAMPLE 2: MITRE ATT&CK Mapping")
    print("="*70 + "\n")
    
    # Load data
    df = pd.read_csv('data/example_logs.csv')
    
    # Map to MITRE
    mapper = MITREMapper()
    df_mapped = mapper.map_dataframe(df)
    
    # Get summary
    summary = mapper.get_attack_summary(df_mapped)
    
    print(f"\n✅ MITRE Mapping Complete")
    print(f"   Techniques detected: {summary['techniques_detected']}")
    print(f"   Tactics involved: {summary['tactics_involved']}")
    print(f"\nTop techniques:")
    for technique, count in list(summary['technique_breakdown'].items())[:5]:
        if technique != 'N/A':
            print(f"   - {technique}: {count}")


def example_3_train_single_model():
    """Example 3: Train a single model"""
    print("\n" + "="*70)
    print("EXAMPLE 3: Training a Single Model (Random Forest)")
    print("="*70 + "\n")
    
    # Load data
    df = pd.read_csv('data/example_logs.csv')
    
    # Initialize trainer
    trainer = ModelTrainer()
    
    # Prepare data
    X_train, X_test, y_train, y_test = trainer.prepare_data(df)
    
    # Train only Random Forest
    rf_model = trainer.train_random_forest(X_train, y_train)
    
    # Evaluate
    metrics = trainer.evaluate_model(rf_model, X_test, y_test, 'random_forest')
    
    print(f"\n✅ Model Training Complete")
    print(f"   Accuracy: {metrics['accuracy']:.4f}")
    print(f"   F1-Score: {metrics['f1_score']:.4f}")


def example_4_custom_detection():
    """Example 4: Custom detection with specific thresholds"""
    print("\n" + "="*70)
    print("EXAMPLE 4: Custom Detection Configuration")
    print("="*70 + "\n")
    
    # This example shows how to modify detection parameters
    import yaml
    
    # Load config
    with open('config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    # Modify detection threshold
    original_threshold = config['detection']['confidence_threshold']
    config['detection']['confidence_threshold'] = 0.85  # More strict
    
    print(f"Original threshold: {original_threshold}")
    print(f"New threshold: {config['detection']['confidence_threshold']}")
    print("\n✅ You can modify config.yaml to customize detection behavior")


def example_5_analyze_specific_ips():
    """Example 5: Analyze specific IP addresses"""
    print("\n" + "="*70)
    print("EXAMPLE 5: Analyzing Specific IP Addresses")
    print("="*70 + "\n")
    
    # Load detection results
    try:
        df = pd.read_csv('reports/detections.csv')
        
        # Find most suspicious IPs
        malicious_df = df[df['predicted_label'] == 'Malicious']
        
        if len(malicious_df) > 0:
            top_sources = malicious_df['src_ip'].value_counts().head(5)
            
            print("Top 5 Most Suspicious Source IPs:")
            for ip, count in top_sources.items():
                print(f"   {ip}: {count} malicious events")
                
                # Show techniques used
                ip_data = malicious_df[malicious_df['src_ip'] == ip]
                if 'mitre_technique_name' in ip_data.columns:
                    techniques = ip_data['mitre_technique_name'].value_counts()
                    print(f"      Techniques: {', '.join(techniques.index[:3].tolist())}")
        else:
            print("No malicious traffic detected")
            
    except FileNotFoundError:
        print("⚠️  No detection results found. Run detection first.")


def example_6_batch_processing():
    """Example 6: Process multiple files"""
    print("\n" + "="*70)
    print("EXAMPLE 6: Batch Processing Multiple Files")
    print("="*70 + "\n")
    
    import os
    
    # Example of processing multiple CSV files
    data_files = [f for f in os.listdir('data') if f.endswith('.csv')]
    
    print(f"Found {len(data_files)} CSV files in data/:")
    for file in data_files:
        file_path = f'data/{file}'
        try:
            df = pd.read_csv(file_path)
            print(f"   ✅ {file}: {len(df)} logs")
        except Exception as e:
            print(f"   ❌ {file}: Error - {str(e)}")


def example_7_export_results():
    """Example 7: Export results in different formats"""
    print("\n" + "="*70)
    print("EXAMPLE 7: Exporting Results")
    print("="*70 + "\n")
    
    try:
        # Load detection results
        df = pd.read_csv('reports/detections.csv')
        
        # Export to different formats
        
        # 1. JSON
        malicious_df = df[df['predicted_label'] == 'Malicious']
        malicious_df.to_json('reports/malicious_only.json', orient='records', indent=2)
        print("✅ Exported to JSON: reports/malicious_only.json")
        
        # 2. Excel (if openpyxl is installed)
        try:
            df.to_excel('reports/detections.xlsx', index=False)
            print("✅ Exported to Excel: reports/detections.xlsx")
        except:
            print("⚠️  Excel export requires: pip install openpyxl")
        
        # 3. Summary statistics
        summary = {
            'total_logs': len(df),
            'malicious': len(df[df['predicted_label'] == 'Malicious']),
            'benign': len(df[df['predicted_label'] == 'Benign']),
            'avg_confidence': df['confidence'].mean()
        }
        
        import json
        with open('reports/summary_stats.json', 'w') as f:
            json.dump(summary, f, indent=2)
        print("✅ Exported summary: reports/summary_stats.json")
        
    except FileNotFoundError:
        print("⚠️  No detection results found. Run detection first.")


def main():
    """Run all examples"""
    print("""
    ╔════════════════════════════════════════════════════════════════╗
    ║                                                                ║
    ║              🛡️  NIDS USAGE EXAMPLES 🛡️                        ║
    ║                                                                ║
    ╚════════════════════════════════════════════════════════════════╝
    
    This script demonstrates various ways to use the NIDS system.
    """)
    
    examples = [
        ("Generate Data", example_1_generate_data),
        ("MITRE Mapping", example_2_mitre_mapping),
        ("Train Model", example_3_train_single_model),
        ("Custom Detection", example_4_custom_detection),
        ("Analyze IPs", example_5_analyze_specific_ips),
        ("Batch Processing", example_6_batch_processing),
        ("Export Results", example_7_export_results),
    ]
    
    print("\nAvailable examples:")
    for i, (name, _) in enumerate(examples, 1):
        print(f"  {i}. {name}")
    print("  0. Run all examples")
    
    try:
        choice = input("\nEnter your choice (0-7): ").strip()
        
        if choice == '0':
            for name, func in examples:
                try:
                    func()
                except Exception as e:
                    print(f"\n❌ Error in {name}: {str(e)}")
        elif choice.isdigit() and 1 <= int(choice) <= len(examples):
            examples[int(choice)-1][1]()
        else:
            print("Invalid choice")
            
    except KeyboardInterrupt:
        print("\n\nExiting...")
    
    print("\n" + "="*70)
    print("Examples complete! Check the output above.")
    print("="*70 + "\n")


if __name__ == "__main__":
    main()

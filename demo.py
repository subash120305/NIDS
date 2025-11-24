"""
Quick Demo Script
Runs a small-scale demo of the NIDS system
"""

import logging
from run_pipeline import NIDSPipeline

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def run_demo():
    """Run a quick demo with small dataset"""
    
    print("""
    ╔════════════════════════════════════════════════════════════════╗
    ║                                                                ║
    ║     🛡️  ADVANCED NETWORK INTRUSION DETECTION SYSTEM 🛡️         ║
    ║                                                                ║
    ║              MITRE ATT&CK Framework Integration                ║
    ║                                                                ║
    ╚════════════════════════════════════════════════════════════════╝
    
    This demo will:
    ✓ Generate 5,000 synthetic network logs with realistic attacks
    ✓ Train 4 machine learning models (RF, XGBoost, NN, Ensemble)
    ✓ Detect intrusions and map to MITRE ATT&CK techniques
    ✓ Generate comprehensive visualizations and reports
    
    Estimated time: 3-5 minutes
    
    """)
    
    input("Press Enter to start the demo...")
    
    # Run pipeline with smaller dataset for demo
    pipeline = NIDSPipeline()
    pipeline.run_complete_pipeline(
        num_logs=5000,  # Smaller dataset for quick demo
        attack_ratio=0.3,
        generate=True,
        train=True,
        evaluate=True,
        detect=True,
        visualize=True
    )
    
    print("""
    
    ╔════════════════════════════════════════════════════════════════╗
    ║                     🎉 DEMO COMPLETE! 🎉                       ║
    ╚════════════════════════════════════════════════════════════════╝
    
    📊 View Your Results:
    
    1. Interactive Dashboard:
       → Open: reports/dashboard.html in your browser
    
    2. Detection Results:
       → Check: reports/detections.json
       → CSV: reports/detections.csv
    
    3. Visualizations:
       → Confusion Matrix: reports/confusion_matrix.png
       → Attack Timeline: reports/attack_timeline.png
       → MITRE Heatmap: reports/mitre_heatmap.png
       → Protocol Distribution: reports/protocol_distribution.png
    
    4. Model Performance:
       → Evaluation Report: reports/evaluation/evaluation_report.txt
       → ROC Curves: reports/evaluation/roc_curves.png
       → Model Comparison: reports/evaluation/model_comparison.png
    
    5. Analysis Report:
       → Summary: reports/analysis_report.txt
    
    🚀 Next Steps:
    
    • Run with larger dataset: python run_pipeline.py --num-logs 50000
    • Customize detection: Edit config.yaml
    • Add custom rules: Modify mitre_mapper.py
    • Train on your data: python train_models.py --data your_data.csv
    
    Thank you for using NIDS! 🛡️
    
    """)


if __name__ == "__main__":
    run_demo()

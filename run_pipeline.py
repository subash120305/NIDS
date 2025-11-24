"""
Complete NIDS Pipeline Orchestrator
Runs the entire pipeline from data generation to visualization
"""

import argparse
import logging
import os
import sys
from datetime import datetime
import yaml

# Import all modules
from data_generator import NetworkLogGenerator
from train_models import ModelTrainer
from detect_intrusions import IntrusionDetector
from visualize_results import NIDSVisualizer
from evaluate_models import ModelEvaluator

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class NIDSPipeline:
    """Complete NIDS pipeline orchestrator"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize pipeline"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.config_path = config_path
        
        # Create directories
        self.create_directories()
    
    def create_directories(self):
        """Create necessary directories"""
        directories = [
            'data',
            'models',
            'reports',
            'logs'
        ]
        
        for directory in directories:
            os.makedirs(directory, exist_ok=True)
            logger.info(f"Created directory: {directory}")
    
    def step_generate_data(self, num_logs: int, attack_ratio: float):
        """Step 1: Generate network logs"""
        logger.info("\n" + "="*80)
        logger.info("STEP 1: GENERATING NETWORK LOGS")
        logger.info("="*80)
        
        generator = NetworkLogGenerator(self.config_path)
        df = generator.generate_logs(num_logs, attack_ratio)
        
        # Save training and test sets
        train_size = int(len(df) * 0.8)
        train_df = df[:train_size]
        test_df = df[train_size:]
        
        train_df.to_csv('data/train_logs.csv', index=False)
        test_df.to_csv('data/test_logs.csv', index=False)
        
        logger.info(f"Training set: {len(train_df)} logs saved to data/train_logs.csv")
        logger.info(f"Test set: {len(test_df)} logs saved to data/test_logs.csv")
        
        return train_df, test_df
    
    def step_train_models(self, train_df):
        """Step 2: Train ML models"""
        logger.info("\n" + "="*80)
        logger.info("STEP 2: TRAINING MACHINE LEARNING MODELS")
        logger.info("="*80)
        
        trainer = ModelTrainer(self.config_path)
        results = trainer.train_all(train_df, 'models/')
        
        logger.info("\nTraining Results:")
        print(results.to_string(index=False))
        
        return results
    
    def step_evaluate_models(self, test_df):
        """Step 3: Evaluate models"""
        logger.info("\n" + "="*80)
        logger.info("STEP 3: EVALUATING MODELS")
        logger.info("="*80)
        
        evaluator = ModelEvaluator('models/', self.config_path)
        results = evaluator.evaluate_all(test_df, 'reports/evaluation/')
        
        logger.info("\nEvaluation Results:")
        print(results.to_string(index=False))
        
        return results
    
    def step_detect_intrusions(self, test_df):
        """Step 4: Detect intrusions"""
        logger.info("\n" + "="*80)
        logger.info("STEP 4: DETECTING INTRUSIONS")
        logger.info("="*80)
        
        detector = IntrusionDetector('models/', self.config_path)
        detections = detector.detect(test_df)
        
        # Save detections
        detector.save_detections(detections, 'reports/detections.json')
        
        return detections
    
    def step_visualize_results(self, detections_df):
        """Step 5: Visualize results"""
        logger.info("\n" + "="*80)
        logger.info("STEP 5: GENERATING VISUALIZATIONS")
        logger.info("="*80)
        
        visualizer = NIDSVisualizer(self.config_path)
        visualizer.generate_report(detections_df)
        
        logger.info(f"\nVisualizations saved to: {visualizer.output_dir}/")
        logger.info(f"  - Confusion Matrix: confusion_matrix.png")
        logger.info(f"  - Attack Timeline: attack_timeline.png")
        logger.info(f"  - MITRE Heatmap: mitre_heatmap.png")
        logger.info(f"  - Protocol Distribution: protocol_distribution.png")
        logger.info(f"  - Interactive Dashboard: dashboard.html")
    
    def run_complete_pipeline(self, num_logs: int = 50000, attack_ratio: float = 0.3,
                            generate: bool = True, train: bool = True,
                            evaluate: bool = True, detect: bool = True,
                            visualize: bool = True):
        """Run the complete NIDS pipeline"""
        start_time = datetime.now()
        
        logger.info("\n" + "="*80)
        logger.info("🛡️  ADVANCED NETWORK INTRUSION DETECTION SYSTEM")
        logger.info("="*80)
        logger.info(f"Pipeline started at: {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        logger.info("")
        
        try:
            # Step 1: Generate data
            if generate:
                train_df, test_df = self.step_generate_data(num_logs, attack_ratio)
            else:
                import pandas as pd
                train_df = pd.read_csv('data/train_logs.csv')
                test_df = pd.read_csv('data/test_logs.csv')
                logger.info("Loaded existing data")
            
            # Step 2: Train models
            if train:
                train_results = self.step_train_models(train_df)
            else:
                logger.info("Skipping training (using existing models)")
            
            # Step 3: Evaluate models
            if evaluate:
                eval_results = self.step_evaluate_models(test_df)
            else:
                logger.info("Skipping evaluation")
            
            # Step 4: Detect intrusions
            if detect:
                detections_df = self.step_detect_intrusions(test_df)
            else:
                import pandas as pd
                detections_df = pd.read_csv('reports/detections.csv')
                logger.info("Loaded existing detections")
            
            # Step 5: Visualize
            if visualize:
                self.step_visualize_results(detections_df)
            else:
                logger.info("Skipping visualization")
            
            # Pipeline complete
            end_time = datetime.now()
            duration = end_time - start_time
            
            logger.info("\n" + "="*80)
            logger.info("✅ PIPELINE COMPLETED SUCCESSFULLY!")
            logger.info("="*80)
            logger.info(f"Total execution time: {duration}")
            logger.info(f"Completed at: {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
            logger.info("")
            logger.info("📊 Results Summary:")
            logger.info(f"  - Training data: data/train_logs.csv")
            logger.info(f"  - Test data: data/test_logs.csv")
            logger.info(f"  - Trained models: models/")
            logger.info(f"  - Detections: reports/detections.json")
            logger.info(f"  - Visualizations: reports/")
            logger.info(f"  - Interactive Dashboard: reports/dashboard.html")
            logger.info("")
            logger.info("🎯 Next Steps:")
            logger.info("  1. Review the interactive dashboard: open reports/dashboard.html")
            logger.info("  2. Check detection results: reports/detections.json")
            logger.info("  3. Analyze MITRE ATT&CK mappings in visualizations")
            logger.info("  4. Review model performance: reports/evaluation/")
            logger.info("")
            
        except Exception as e:
            logger.error(f"\n❌ Pipeline failed with error: {str(e)}")
            import traceback
            traceback.print_exc()
            sys.exit(1)


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description='Run the complete NIDS pipeline',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run complete pipeline with default settings
  python run_pipeline.py
  
  # Generate 100k logs with 40% attack traffic
  python run_pipeline.py --num-logs 100000 --attack-ratio 0.4
  
  # Only run detection and visualization (skip training)
  python run_pipeline.py --no-train --detect --visualize
  
  # Run only data generation
  python run_pipeline.py --generate --no-train --no-detect --no-visualize
        """
    )
    
    parser.add_argument('--num-logs', type=int, default=50000,
                       help='Number of logs to generate (default: 50000)')
    parser.add_argument('--attack-ratio', type=float, default=0.3,
                       help='Ratio of attack traffic 0-1 (default: 0.3)')
    parser.add_argument('--config', type=str, default='config.yaml',
                       help='Configuration file path')
    
    # Pipeline steps
    parser.add_argument('--generate', action='store_true', default=True,
                       help='Generate new data')
    parser.add_argument('--no-generate', action='store_false', dest='generate',
                       help='Skip data generation')
    
    parser.add_argument('--train', action='store_true', default=True,
                       help='Train models')
    parser.add_argument('--no-train', action='store_false', dest='train',
                       help='Skip training')
    
    parser.add_argument('--evaluate', action='store_true', default=True,
                       help='Evaluate models')
    parser.add_argument('--no-evaluate', action='store_false', dest='evaluate',
                       help='Skip evaluation')
    
    parser.add_argument('--detect', action='store_true', default=True,
                       help='Run detection')
    parser.add_argument('--no-detect', action='store_false', dest='detect',
                       help='Skip detection')
    
    parser.add_argument('--visualize', action='store_true', default=True,
                       help='Generate visualizations')
    parser.add_argument('--no-visualize', action='store_false', dest='visualize',
                       help='Skip visualization')
    
    args = parser.parse_args()
    
    # Run pipeline
    pipeline = NIDSPipeline(args.config)
    pipeline.run_complete_pipeline(
        num_logs=args.num_logs,
        attack_ratio=args.attack_ratio,
        generate=args.generate,
        train=args.train,
        evaluate=args.evaluate,
        detect=args.detect,
        visualize=args.visualize
    )


if __name__ == "__main__":
    main()

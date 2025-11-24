"""
Model Evaluation Module
Comprehensive evaluation of trained models
"""

import pandas as pd
import numpy as np
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, roc_curve, classification_report, confusion_matrix
)
import matplotlib.pyplot as plt
import seaborn as sns
import yaml
import argparse
import joblib
import json
import os
import logging
from tensorflow import keras
from feature_engineering import FeatureEngineer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ModelEvaluator:
    """Evaluate trained models on test data"""
    
    def __init__(self, models_dir: str, config_path: str = "config.yaml"):
        """Initialize evaluator"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.models_dir = models_dir
        self.models = {}
        self.feature_engineer = FeatureEngineer(config_path)
        self.results = []
        
        self.load_models()
        self.load_preprocessors()
    
    def load_models(self):
        """Load trained models"""
        logger.info("Loading models for evaluation...")
        
        # Load feature columns
        with open(f"{self.models_dir}/feature_columns.json", 'r') as f:
            self.feature_cols = json.load(f)
        
        # Load models
        model_files = {
            'random_forest': 'random_forest.pkl',
            'xgboost': 'xgboost.pkl',
            'ensemble': 'ensemble.pkl'
        }
        
        for model_name, filename in model_files.items():
            filepath = f"{self.models_dir}/{filename}"
            if os.path.exists(filepath):
                self.models[model_name] = joblib.load(filepath)
                logger.info(f"Loaded {model_name}")
        
        # Load neural network
        nn_path = f"{self.models_dir}/neural_network.h5"
        if os.path.exists(nn_path):
            self.models['neural_network'] = keras.models.load_model(nn_path)
            logger.info("Loaded neural_network")
    
    def load_preprocessors(self):
        """Load preprocessors"""
        self.feature_engineer.load_preprocessors(self.models_dir)
    
    def prepare_test_data(self, df: pd.DataFrame):
        """Prepare test data"""
        logger.info("Preparing test data...")
        
        # Engineer features
        df = self.feature_engineer.engineer_features(df, fit=False)
        
        # Get features and labels
        existing_cols = [col for col in self.feature_cols if col in df.columns]
        X = df[existing_cols]
        y = (df['label'] == 'Malicious').astype(int)
        
        # Scale
        X = self.feature_engineer.scale_features(
            pd.DataFrame(X, columns=existing_cols),
            existing_cols,
            fit=False
        )
        
        return X, y
    
    def evaluate_model(self, model, X_test, y_test, model_name: str):
        """Evaluate a single model"""
        logger.info(f"Evaluating {model_name}...")
        
        # Predictions
        if model_name == 'neural_network':
            y_pred_proba = model.predict(X_test, verbose=0).flatten()
            y_pred = (y_pred_proba > 0.5).astype(int)
        else:
            y_pred = model.predict(X_test)
            y_pred_proba = model.predict_proba(X_test)[:, 1]
        
        # Calculate metrics
        metrics = {
            'model': model_name,
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, zero_division=0),
            'recall': recall_score(y_test, y_pred, zero_division=0),
            'f1_score': f1_score(y_test, y_pred, zero_division=0),
            'roc_auc': roc_auc_score(y_test, y_pred_proba)
        }
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        metrics['true_negatives'] = int(cm[0][0])
        metrics['false_positives'] = int(cm[0][1])
        metrics['false_negatives'] = int(cm[1][0])
        metrics['true_positives'] = int(cm[1][1])
        
        # False positive rate and false negative rate
        metrics['fpr'] = metrics['false_positives'] / (metrics['false_positives'] + metrics['true_negatives'])
        metrics['fnr'] = metrics['false_negatives'] / (metrics['false_negatives'] + metrics['true_positives'])
        
        self.results.append(metrics)
        
        # Print results
        logger.info(f"\n{model_name} Evaluation Results:")
        logger.info(f"  Accuracy:  {metrics['accuracy']:.4f}")
        logger.info(f"  Precision: {metrics['precision']:.4f}")
        logger.info(f"  Recall:    {metrics['recall']:.4f}")
        logger.info(f"  F1-Score:  {metrics['f1_score']:.4f}")
        logger.info(f"  ROC-AUC:   {metrics['roc_auc']:.4f}")
        logger.info(f"  FPR:       {metrics['fpr']:.4f}")
        logger.info(f"  FNR:       {metrics['fnr']:.4f}")
        
        return metrics, y_pred, y_pred_proba
    
    def plot_roc_curves(self, X_test, y_test, output_file: str):
        """Plot ROC curves for all models"""
        logger.info("Generating ROC curves...")
        
        plt.figure(figsize=(10, 8))
        
        for model_name, model in self.models.items():
            # Get predictions
            if model_name == 'neural_network':
                y_pred_proba = model.predict(X_test, verbose=0).flatten()
            else:
                y_pred_proba = model.predict_proba(X_test)[:, 1]
            
            # Calculate ROC curve
            fpr, tpr, _ = roc_curve(y_test, y_pred_proba)
            auc = roc_auc_score(y_test, y_pred_proba)
            
            # Plot
            plt.plot(fpr, tpr, linewidth=2, label=f'{model_name} (AUC = {auc:.3f})')
        
        # Plot diagonal
        plt.plot([0, 1], [0, 1], 'k--', linewidth=1, label='Random Classifier')
        
        plt.xlabel('False Positive Rate', fontsize=12)
        plt.ylabel('True Positive Rate', fontsize=12)
        plt.title('ROC Curves - Model Comparison', fontsize=16, fontweight='bold')
        plt.legend(loc='lower right', fontsize=10)
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"ROC curves saved to {output_file}")
    
    def plot_model_comparison(self, output_file: str):
        """Plot model comparison chart"""
        logger.info("Generating model comparison chart...")
        
        results_df = pd.DataFrame(self.results)
        
        # Select metrics to compare
        metrics = ['accuracy', 'precision', 'recall', 'f1_score', 'roc_auc']
        
        # Plot
        fig, ax = plt.subplots(figsize=(12, 6))
        
        x = np.arange(len(metrics))
        width = 0.15
        
        for i, model_name in enumerate(results_df['model']):
            values = results_df[results_df['model'] == model_name][metrics].values[0]
            ax.bar(x + i * width, values, width, label=model_name)
        
        ax.set_xlabel('Metrics', fontsize=12)
        ax.set_ylabel('Score', fontsize=12)
        ax.set_title('Model Performance Comparison', fontsize=16, fontweight='bold')
        ax.set_xticks(x + width * (len(results_df) - 1) / 2)
        ax.set_xticklabels([m.replace('_', ' ').title() for m in metrics])
        ax.legend(fontsize=10)
        ax.set_ylim([0, 1.1])
        ax.grid(True, alpha=0.3, axis='y')
        
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Model comparison saved to {output_file}")
    
    def generate_evaluation_report(self, output_dir: str):
        """Generate comprehensive evaluation report"""
        logger.info("Generating evaluation report...")
        
        os.makedirs(output_dir, exist_ok=True)
        
        # Save results as CSV
        results_df = pd.DataFrame(self.results)
        results_df.to_csv(f"{output_dir}/evaluation_metrics.csv", index=False)
        
        # Save as JSON
        with open(f"{output_dir}/evaluation_metrics.json", 'w') as f:
            json.dump(self.results, f, indent=2)
        
        # Generate text report
        report_lines = []
        report_lines.append("="*80)
        report_lines.append("MODEL EVALUATION REPORT")
        report_lines.append("="*80)
        report_lines.append("")
        
        for result in self.results:
            report_lines.append(f"Model: {result['model']}")
            report_lines.append("-"*80)
            report_lines.append(f"  Accuracy:        {result['accuracy']:.4f}")
            report_lines.append(f"  Precision:       {result['precision']:.4f}")
            report_lines.append(f"  Recall:          {result['recall']:.4f}")
            report_lines.append(f"  F1-Score:        {result['f1_score']:.4f}")
            report_lines.append(f"  ROC-AUC:         {result['roc_auc']:.4f}")
            report_lines.append(f"  False Pos Rate:  {result['fpr']:.4f}")
            report_lines.append(f"  False Neg Rate:  {result['fnr']:.4f}")
            report_lines.append("")
            report_lines.append(f"  Confusion Matrix:")
            report_lines.append(f"    True Negatives:  {result['true_negatives']}")
            report_lines.append(f"    False Positives: {result['false_positives']}")
            report_lines.append(f"    False Negatives: {result['false_negatives']}")
            report_lines.append(f"    True Positives:  {result['true_positives']}")
            report_lines.append("")
        
        # Best model
        best_model = max(self.results, key=lambda x: x['f1_score'])
        report_lines.append("="*80)
        report_lines.append(f"BEST MODEL: {best_model['model']} (F1-Score: {best_model['f1_score']:.4f})")
        report_lines.append("="*80)
        
        # Save report
        with open(f"{output_dir}/evaluation_report.txt", 'w') as f:
            f.write('\n'.join(report_lines))
        
        logger.info(f"Evaluation report saved to {output_dir}/evaluation_report.txt")
        
        # Print to console
        print('\n'.join(report_lines))
    
    def evaluate_all(self, test_data: pd.DataFrame, output_dir: str):
        """Evaluate all models"""
        logger.info("Starting comprehensive model evaluation...")
        
        # Prepare data
        X_test, y_test = self.prepare_test_data(test_data)
        
        # Evaluate each model
        for model_name, model in self.models.items():
            self.evaluate_model(model, X_test, y_test, model_name)
        
        # Generate visualizations
        self.plot_roc_curves(X_test, y_test, f"{output_dir}/roc_curves.png")
        self.plot_model_comparison(f"{output_dir}/model_comparison.png")
        
        # Generate report
        self.generate_evaluation_report(output_dir)
        
        logger.info("\n✅ Evaluation complete!")
        
        return pd.DataFrame(self.results)


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Evaluate trained models')
    parser.add_argument('--models', type=str, default='models/', help='Models directory')
    parser.add_argument('--test-data', type=str, required=True, help='Test data CSV file')
    parser.add_argument('--output', type=str, default='reports/evaluation/', help='Output directory')
    parser.add_argument('--config', type=str, default='config.yaml', help='Configuration file')
    
    args = parser.parse_args()
    
    # Load test data
    logger.info(f"Loading test data from {args.test_data}...")
    test_df = pd.read_csv(args.test_data)
    
    # Evaluate
    evaluator = ModelEvaluator(args.models, args.config)
    results = evaluator.evaluate_all(test_df, args.output)
    
    logger.info("\n✅ Model evaluation complete!")


if __name__ == "__main__":
    main()

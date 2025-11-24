"""
Real-time Intrusion Detection Engine
Real-time network intrusion detection with ML and MITRE ATT&CK mapping

Author: Subash S
Project: Advanced Network Intrusion Detection System (NIDS)
"""

import pandas as pd
import numpy as np
import yaml
import argparse
import joblib
import json
import os
import logging
from tensorflow import keras
from feature_engineering import FeatureEngineer
from mitre_mapper import MITREMapper
from sklearn.ensemble import IsolationForest

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class IntrusionDetector:
    """Real-time intrusion detection system"""
    
    def __init__(self, models_dir: str, config_path: str = "config.yaml"):
        """Initialize detector with trained models"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.models_dir = models_dir
        self.models = {}
        self.feature_engineer = FeatureEngineer(config_path)
        self.mitre_mapper = MITREMapper(config_path)
        self.anomaly_detector = None
        
        self.load_models()
        self.load_preprocessors()
        
    def load_models(self):
        """Load trained models"""
        logger.info("Loading trained models...")
        
        # Load feature columns
        with open(f"{self.models_dir}/feature_columns.json", 'r') as f:
            self.feature_cols = json.load(f)
        
        # Load ML models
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
        logger.info("Loading preprocessors...")
        self.feature_engineer.load_preprocessors(self.models_dir)
    
    def setup_anomaly_detection(self):
        """Setup anomaly detection"""
        if self.config['detection']['enable_anomaly_detection']:
            logger.info("Setting up anomaly detection...")
            anomaly_config = self.config['detection']['anomaly_detection']
            
            if anomaly_config['algorithm'] == 'isolation_forest':
                self.anomaly_detector = IsolationForest(
                    contamination=anomaly_config['contamination'],
                    random_state=42
                )
    
    def preprocess_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """Preprocess input data"""
        logger.info("Preprocessing data...")
        
        # Engineer features
        df = self.feature_engineer.engineer_features(df, fit=False)
        
        # Filter feature columns
        existing_cols = [col for col in self.feature_cols if col in df.columns]
        X = df[existing_cols]
        
        # Scale features
        X = self.feature_engineer.scale_features(
            pd.DataFrame(X, columns=existing_cols), 
            existing_cols, 
            fit=False
        )
        
        return X, df
    
    def detect_with_models(self, X: pd.DataFrame) -> dict:
        """Run detection with all models"""
        logger.info("Running ML-based detection...")
        
        predictions = {}
        probabilities = {}
        
        for model_name, model in self.models.items():
            if model_name == 'neural_network':
                proba = model.predict(X, verbose=0).flatten()
                pred = (proba > 0.5).astype(int)
            else:
                pred = model.predict(X)
                proba = model.predict_proba(X)[:, 1]
            
            predictions[model_name] = pred
            probabilities[model_name] = proba
        
        return predictions, probabilities
    
    def detect_anomalies(self, X: pd.DataFrame) -> np.ndarray:
        """Detect anomalies using unsupervised learning"""
        if self.anomaly_detector is None:
            return np.zeros(len(X))
        
        logger.info("Running anomaly detection...")
        
        # Fit and predict
        anomaly_scores = self.anomaly_detector.fit_predict(X)
        # Convert: -1 (anomaly) to 1, 1 (normal) to 0
        anomaly_labels = (anomaly_scores == -1).astype(int)
        
        return anomaly_labels
    
    def ensemble_predictions(self, predictions: dict, probabilities: dict) -> tuple:
        """Combine predictions from multiple models"""
        logger.info("Creating ensemble predictions...")
        
        # Use voting
        voting_method = self.config['models']['ensemble'].get('voting', 'soft')
        
        if voting_method == 'soft':
            # Average probabilities
            avg_proba = np.mean(list(probabilities.values()), axis=0)
            final_pred = (avg_proba > self.config['detection']['confidence_threshold']).astype(int)
            final_proba = avg_proba
        else:
            # Hard voting
            vote_matrix = np.array(list(predictions.values()))
            final_pred = (np.mean(vote_matrix, axis=0) > 0.5).astype(int)
            final_proba = np.mean(list(probabilities.values()), axis=0)
        
        return final_pred, final_proba
    
    def detect(self, df: pd.DataFrame) -> pd.DataFrame:
        """Complete detection pipeline"""
        logger.info(f"Starting detection on {len(df)} network logs...")
        
        # Preprocess
        X, df_processed = self.preprocess_data(df)
        
        # ML detection
        predictions, probabilities = self.detect_with_models(X)
        
        # Ensemble
        final_pred, final_proba = self.ensemble_predictions(predictions, probabilities)
        
        # Anomaly detection
        if self.config['detection']['enable_anomaly_detection']:
            self.setup_anomaly_detection()
            anomaly_labels = self.detect_anomalies(X)
            df_processed['anomaly_detected'] = anomaly_labels
            
            # Combine with ML predictions
            final_pred = np.logical_or(final_pred, anomaly_labels).astype(int)
        
        # Add predictions to dataframe
        df_processed['predicted_label'] = ['Malicious' if p == 1 else 'Benign' for p in final_pred]
        df_processed['confidence'] = final_proba
        
        # Add individual model predictions
        for model_name, pred in predictions.items():
            df_processed[f'pred_{model_name}'] = pred
        
        # MITRE ATT&CK mapping for detected threats
        malicious_mask = df_processed['predicted_label'] == 'Malicious'
        if malicious_mask.sum() > 0:
            logger.info(f"Mapping {malicious_mask.sum()} detected threats to MITRE ATT&CK...")
            df_processed = self.mitre_mapper.map_dataframe(df_processed)
        
        # Detection summary
        num_malicious = (final_pred == 1).sum()
        num_benign = (final_pred == 0).sum()
        
        logger.info(f"\n{'='*60}")
        logger.info(f"DETECTION SUMMARY")
        logger.info(f"{'='*60}")
        logger.info(f"Total logs analyzed: {len(df)}")
        logger.info(f"Malicious detected:  {num_malicious} ({num_malicious/len(df)*100:.2f}%)")
        logger.info(f"Benign detected:     {num_benign} ({num_benign/len(df)*100:.2f}%)")
        logger.info(f"Average confidence:  {final_proba.mean():.4f}")
        
        if 'mitre_technique_name' in df_processed.columns:
            logger.info(f"\nTop MITRE ATT&CK Techniques Detected:")
            top_techniques = df_processed[df_processed['predicted_label'] == 'Malicious']['mitre_technique_name'].value_counts().head(5)
            for technique, count in top_techniques.items():
                logger.info(f"  {technique}: {count}")
        
        return df_processed
    
    def save_detections(self, df: pd.DataFrame, output_path: str):
        """Save detection results"""
        # Save full results
        df.to_csv(output_path.replace('.json', '.csv'), index=False)
        logger.info(f"Detections saved to {output_path.replace('.json', '.csv')}")
        
        # Save summary as JSON
        malicious_df = df[df['predicted_label'] == 'Malicious']
        
        summary = {
            'total_logs': len(df),
            'malicious_count': len(malicious_df),
            'benign_count': len(df) - len(malicious_df),
            'detection_rate': len(malicious_df) / len(df) * 100,
            'avg_confidence': float(df['confidence'].mean()),
            'detections': []
        }
        
        # Add individual detections
        for _, row in malicious_df.iterrows():
            detection = {
                'timestamp': str(row['timestamp']),
                'src_ip': row['src_ip'],
                'dst_ip': row['dst_ip'],
                'protocol': row['protocol'],
                'confidence': float(row['confidence']),
            }
            
            if 'mitre_technique_name' in row:
                detection['mitre_technique'] = row['mitre_technique_name']
                detection['mitre_tactic'] = row['mitre_tactic']
                detection['mitre_technique_id'] = row['mitre_technique_id']
            
            summary['detections'].append(detection)
        
        with open(output_path, 'w') as f:
            json.dump(summary, f, indent=2)
        
        logger.info(f"Detection summary saved to {output_path}")


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Detect network intrusions')
    parser.add_argument('--input', type=str, required=True, help='Input CSV file')
    parser.add_argument('--models', type=str, default='models/', help='Models directory')
    parser.add_argument('--output', type=str, default='reports/detections.json', help='Output file')
    parser.add_argument('--config', type=str, default='config.yaml', help='Configuration file')
    
    args = parser.parse_args()
    
    # Create output directory
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    
    # Load data
    logger.info(f"Loading data from {args.input}...")
    df = pd.read_csv(args.input)
    
    # Detect
    detector = IntrusionDetector(args.models, args.config)
    results = detector.detect(df)
    
    # Save
    detector.save_detections(results, args.output)
    
    logger.info("\n✅ Detection complete!")


if __name__ == "__main__":
    main()

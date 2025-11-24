"""
Machine Learning Model Training Module
Trains multiple models for intrusion detection

Author: Subash S
Project: Advanced Network Intrusion Detection System (NIDS)
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, roc_curve
from xgboost import XGBClassifier
from tensorflow import keras
from tensorflow.keras import layers
from imblearn.over_sampling import SMOTE
import yaml
import argparse
import joblib
import os
import logging
import json
from feature_engineering import FeatureEngineer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ModelTrainer:
    """Train and evaluate ML models for intrusion detection"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize model trainer"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.models = {}
        self.feature_engineer = FeatureEngineer(config_path)
        self.feature_cols = None
        
    def prepare_data(self, df: pd.DataFrame) -> tuple:
        """Prepare data for training"""
        logger.info("Preparing data for training...")
        
        # Engineer features
        df = self.feature_engineer.engineer_features(df, fit=True)
        
        # Get feature columns
        self.feature_cols = self.feature_engineer.get_feature_columns()
        
        # Filter only existing columns
        self.feature_cols = [col for col in self.feature_cols if col in df.columns]
        
        logger.info(f"Using {len(self.feature_cols)} features for training")
        
        # Prepare X and y
        X = df[self.feature_cols]
        y = (df['label'] == 'Malicious').astype(int)
        
        # Handle class imbalance with SMOTE
        logger.info("Applying SMOTE for class balancing...")
        smote = SMOTE(random_state=42)
        X_balanced, y_balanced = smote.fit_resample(X, y)
        
        logger.info(f"Original dataset: {len(X)} samples")
        logger.info(f"Balanced dataset: {len(X_balanced)} samples")
        logger.info(f"Class distribution: {np.bincount(y_balanced)}")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_balanced, y_balanced, test_size=0.2, random_state=42, stratify=y_balanced
        )
        
        # Scale features
        X_train = pd.DataFrame(X_train, columns=self.feature_cols)
        X_test = pd.DataFrame(X_test, columns=self.feature_cols)
        
        X_train = self.feature_engineer.scale_features(X_train, self.feature_cols, fit=True)
        X_test = self.feature_engineer.scale_features(X_test, self.feature_cols, fit=False)
        
        return X_train, X_test, y_train, y_test
    
    def train_random_forest(self, X_train, y_train) -> RandomForestClassifier:
        """Train Random Forest model"""
        logger.info("Training Random Forest model...")
        
        rf_config = self.config['models']['random_forest']
        
        rf_model = RandomForestClassifier(
            n_estimators=rf_config['n_estimators'],
            max_depth=rf_config['max_depth'],
            min_samples_split=rf_config['min_samples_split'],
            min_samples_leaf=rf_config['min_samples_leaf'],
            random_state=rf_config['random_state'],
            n_jobs=rf_config['n_jobs'],
            verbose=1
        )
        
        rf_model.fit(X_train, y_train)
        
        # Cross-validation
        cv_scores = cross_val_score(rf_model, X_train, y_train, cv=5, scoring='f1')
        logger.info(f"Random Forest CV F1-Score: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
        
        self.models['random_forest'] = rf_model
        return rf_model
    
    def train_xgboost(self, X_train, y_train) -> XGBClassifier:
        """Train XGBoost model"""
        logger.info("Training XGBoost model...")
        
        xgb_config = self.config['models']['xgboost']
        
        xgb_model = XGBClassifier(
            n_estimators=xgb_config['n_estimators'],
            learning_rate=xgb_config['learning_rate'],
            max_depth=xgb_config['max_depth'],
            subsample=xgb_config['subsample'],
            colsample_bytree=xgb_config['colsample_bytree'],
            random_state=xgb_config['random_state'],
            eval_metric='logloss',
            use_label_encoder=False
        )
        
        xgb_model.fit(X_train, y_train, verbose=True)
        
        # Cross-validation
        cv_scores = cross_val_score(xgb_model, X_train, y_train, cv=5, scoring='f1')
        logger.info(f"XGBoost CV F1-Score: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
        
        self.models['xgboost'] = xgb_model
        return xgb_model
    
    def train_neural_network(self, X_train, y_train, X_val, y_val):
        """Train Neural Network model"""
        logger.info("Training Neural Network model...")
        
        nn_config = self.config['models']['neural_network']
        
        # Build model
        model = keras.Sequential()
        model.add(layers.Input(shape=(X_train.shape[1],)))
        
        # Hidden layers
        for units in nn_config['hidden_layers']:
            model.add(layers.Dense(units, activation=nn_config['activation']))
            model.add(layers.Dropout(nn_config['dropout_rate']))
        
        # Output layer
        model.add(layers.Dense(1, activation='sigmoid'))
        
        # Compile
        model.compile(
            optimizer=keras.optimizers.Adam(learning_rate=nn_config['learning_rate']),
            loss='binary_crossentropy',
            metrics=['accuracy', keras.metrics.AUC(name='auc')]
        )
        
        # Early stopping
        early_stopping = keras.callbacks.EarlyStopping(
            monitor='val_loss',
            patience=nn_config['early_stopping_patience'],
            restore_best_weights=True
        )
        
        # Train
        history = model.fit(
            X_train, y_train,
            validation_data=(X_val, y_val),
            epochs=nn_config['epochs'],
            batch_size=nn_config['batch_size'],
            callbacks=[early_stopping],
            verbose=1
        )
        
        self.models['neural_network'] = model
        return model
    
    def create_ensemble(self, X_train, y_train):
        """Create ensemble model"""
        logger.info("Creating ensemble model...")
        
        if 'random_forest' not in self.models or 'xgboost' not in self.models:
            logger.warning("Not all base models available for ensemble")
            return None
        
        ensemble_config = self.config['models']['ensemble']
        
        ensemble = VotingClassifier(
            estimators=[
                ('rf', self.models['random_forest']),
                ('xgb', self.models['xgboost'])
            ],
            voting=ensemble_config['voting'],
            weights=ensemble_config['weights'][:2]  # Only RF and XGB
        )
        
        ensemble.fit(X_train, y_train)
        
        self.models['ensemble'] = ensemble
        return ensemble
    
    def evaluate_model(self, model, X_test, y_test, model_name: str) -> dict:
        """Evaluate model performance"""
        logger.info(f"Evaluating {model_name} model...")
        
        # Predictions
        if model_name == 'neural_network':
            y_pred_proba = model.predict(X_test).flatten()
            y_pred = (y_pred_proba > 0.5).astype(int)
        else:
            y_pred = model.predict(X_test)
            y_pred_proba = model.predict_proba(X_test)[:, 1]
        
        # Metrics
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
        
        metrics = {
            'model': model_name,
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred),
            'recall': recall_score(y_test, y_pred),
            'f1_score': f1_score(y_test, y_pred),
            'roc_auc': roc_auc_score(y_test, y_pred_proba)
        }
        
        logger.info(f"\n{model_name} Performance:")
        logger.info(f"  Accuracy:  {metrics['accuracy']:.4f}")
        logger.info(f"  Precision: {metrics['precision']:.4f}")
        logger.info(f"  Recall:    {metrics['recall']:.4f}")
        logger.info(f"  F1-Score:  {metrics['f1_score']:.4f}")
        logger.info(f"  ROC-AUC:   {metrics['roc_auc']:.4f}")
        
        # Classification report
        logger.info(f"\nClassification Report:\n{classification_report(y_test, y_pred)}")
        
        return metrics
    
    def get_feature_importance(self, model, model_name: str) -> pd.DataFrame:
        """Get feature importance"""
        if model_name in ['random_forest', 'xgboost']:
            importance = model.feature_importances_
            feature_importance = pd.DataFrame({
                'feature': self.feature_cols,
                'importance': importance
            }).sort_values('importance', ascending=False)
            
            logger.info(f"\nTop 10 Important Features for {model_name}:")
            print(feature_importance.head(10).to_string(index=False))
            
            return feature_importance
        return None
    
    def save_models(self, output_dir: str):
        """Save trained models"""
        os.makedirs(output_dir, exist_ok=True)
        
        for model_name, model in self.models.items():
            if model_name == 'neural_network':
                model.save(f"{output_dir}/{model_name}.h5")
            else:
                joblib.dump(model, f"{output_dir}/{model_name}.pkl")
            logger.info(f"Saved {model_name} to {output_dir}")
        
        # Save feature columns
        with open(f"{output_dir}/feature_columns.json", 'w') as f:
            json.dump(self.feature_cols, f)
        
        # Save preprocessors
        self.feature_engineer.save_preprocessors(output_dir)
    
    def train_all(self, df: pd.DataFrame, output_dir: str):
        """Train all models"""
        logger.info("Starting complete training pipeline...")
        
        # Prepare data
        X_train, X_test, y_train, y_test = self.prepare_data(df)
        
        # Split validation set for neural network
        X_train_nn, X_val_nn, y_train_nn, y_val_nn = train_test_split(
            X_train, y_train, test_size=0.2, random_state=42
        )
        
        # Train models
        self.train_random_forest(X_train, y_train)
        self.train_xgboost(X_train, y_train)
        self.train_neural_network(X_train_nn, y_train_nn, X_val_nn, y_val_nn)
        self.create_ensemble(X_train, y_train)
        
        # Evaluate all models
        results = []
        for model_name, model in self.models.items():
            if model_name != 'ensemble':  # Evaluate ensemble separately
                metrics = self.evaluate_model(model, X_test, y_test, model_name)
                results.append(metrics)
                
                # Get feature importance
                self.get_feature_importance(model, model_name)
        
        # Evaluate ensemble
        if 'ensemble' in self.models:
            metrics = self.evaluate_model(self.models['ensemble'], X_test, y_test, 'ensemble')
            results.append(metrics)
        
        # Save results
        results_df = pd.DataFrame(results)
        results_df.to_csv(f"{output_dir}/training_results.csv", index=False)
        logger.info(f"\nTraining results saved to {output_dir}/training_results.csv")
        
        # Save models
        self.save_models(output_dir)
        
        logger.info("\n✅ Training pipeline complete!")
        
        return results_df


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Train ML models for intrusion detection')
    parser.add_argument('--data', type=str, required=True, help='Input CSV file')
    parser.add_argument('--output', type=str, default='models/', help='Output directory for models')
    parser.add_argument('--config', type=str, default='config.yaml', help='Configuration file')
    
    args = parser.parse_args()
    
    # Load data
    logger.info(f"Loading data from {args.data}...")
    df = pd.read_csv(args.data)
    
    # Train models
    trainer = ModelTrainer(args.config)
    results = trainer.train_all(df, args.output)
    
    # Display summary
    logger.info("\n" + "="*60)
    logger.info("TRAINING SUMMARY")
    logger.info("="*60)
    print(results.to_string(index=False))
    
    # Generate visualizations
    logger.info("\n" + "="*60)
    logger.info("GENERATING TRAINING VISUALIZATIONS")
    logger.info("="*60)
    
    try:
        import subprocess
        result = subprocess.run([
            'python3', 'visualize_training.py',
            '--input', f'{args.output}/training_results.csv',
            '--output-dir', 'reports/'
        ], capture_output=True, text=True)
        
        if result.returncode == 0:
            logger.info("✅ Training visualizations generated successfully!")
            logger.info("   • reports/model_comparison.png")
            logger.info("   • reports/training_summary.png")
        else:
            logger.warning("⚠️  Could not generate visualizations automatically")
            logger.info("   Run manually: python3 visualize_training.py")
    except Exception as e:
        logger.warning(f"⚠️  Could not generate visualizations: {e}")
        logger.info("   Run manually: python3 visualize_training.py")



if __name__ == "__main__":
    main()

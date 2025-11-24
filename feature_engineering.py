"""
Feature Engineering Module for NIDS
Extracts and engineers features from raw network logs
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, MinMaxScaler, LabelEncoder
from datetime import datetime
import logging
import yaml
import argparse
import joblib
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class FeatureEngineer:
    """Extract and engineer features from network logs"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize feature engineer"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.label_encoders = {}
        self.scaler = None
        
    def extract_temporal_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract time-based features"""
        logger.info("Extracting temporal features...")
        
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['time_hour'] = df['timestamp'].dt.hour
        df['time_day'] = df['timestamp'].dt.day
        df['time_weekday'] = df['timestamp'].dt.weekday
        df['time_month'] = df['timestamp'].dt.month
        
        # Cyclical encoding for time features
        df['hour_sin'] = np.sin(2 * np.pi * df['time_hour'] / 24)
        df['hour_cos'] = np.cos(2 * np.pi * df['time_hour'] / 24)
        df['weekday_sin'] = np.sin(2 * np.pi * df['time_weekday'] / 7)
        df['weekday_cos'] = np.cos(2 * np.pi * df['time_weekday'] / 7)
        
        return df
    
    def extract_statistical_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract statistical features"""
        logger.info("Extracting statistical features...")
        
        # Byte rate
        df['byte_rate'] = df['bytes'] / (df['duration'] + 0.001)  # Avoid division by zero
        
        # Packets per second
        df['packets_per_second'] = df['packet_count'] / (df['duration'] + 0.001)
        
        # Average packet size
        df['avg_packet_size'] = df['bytes'] / (df['packet_count'] + 1)
        
        # Port entropy (randomness)
        df['src_port_entropy'] = df.groupby('src_ip')['src_port'].transform(
            lambda x: -sum(p * np.log2(p + 1e-10) for p in pd.Series(x).value_counts(normalize=True))
        )
        
        df['dst_port_entropy'] = df.groupby('dst_ip')['dst_port'].transform(
            lambda x: -sum(p * np.log2(p + 1e-10) for p in pd.Series(x).value_counts(normalize=True))
        )
        
        return df
    
    def extract_connection_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract connection-based features"""
        logger.info("Extracting connection features...")
        
        # Connection frequency by source IP
        df['src_ip_frequency'] = df.groupby('src_ip')['src_ip'].transform('count')
        
        # Connection frequency by destination IP
        df['dst_ip_frequency'] = df.groupby('dst_ip')['dst_ip'].transform('count')
        
        # Unique destinations per source
        df['unique_dst_per_src'] = df.groupby('src_ip')['dst_ip'].transform('nunique')
        
        # Unique sources per destination
        df['unique_src_per_dst'] = df.groupby('dst_ip')['src_ip'].transform('nunique')
        
        return df
    
    def extract_protocol_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract protocol-based features"""
        logger.info("Extracting protocol features...")
        
        # Protocol distribution per source IP
        protocol_counts = df.groupby(['src_ip', 'protocol']).size().unstack(fill_value=0)
        protocol_diversity = protocol_counts.apply(lambda x: (x > 0).sum(), axis=1)
        df['protocol_diversity'] = df['src_ip'].map(protocol_diversity)
        
        # Port usage patterns
        df['is_common_port'] = df['dst_port'].isin([80, 443, 53, 21, 22, 25, 8080]).astype(int)
        df['is_high_port'] = (df['dst_port'] > 1024).astype(int)
        
        return df
    
    def extract_ip_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract IP-based features"""
        logger.info("Extracting IP features...")
        
        # Check if IP is internal (simplified)
        def is_internal_ip(ip):
            if pd.isna(ip):
                return 0
            parts = str(ip).split('.')
            if len(parts) != 4:
                return 0
            try:
                first_octet = int(parts[0])
                second_octet = int(parts[1])
                if first_octet == 10:
                    return 1
                elif first_octet == 172 and 16 <= second_octet <= 31:
                    return 1
                elif first_octet == 192 and second_octet == 168:
                    return 1
            except:
                return 0
            return 0
        
        df['src_is_internal'] = df['src_ip'].apply(is_internal_ip)
        df['dst_is_internal'] = df['dst_ip'].apply(is_internal_ip)
        df['is_internal_to_external'] = ((df['src_is_internal'] == 1) & (df['dst_is_internal'] == 0)).astype(int)
        df['is_external_to_internal'] = ((df['src_is_internal'] == 0) & (df['dst_is_internal'] == 1)).astype(int)
        
        return df
    
    def encode_categorical_features(self, df: pd.DataFrame, fit: bool = True) -> pd.DataFrame:
        """Encode categorical features"""
        logger.info("Encoding categorical features...")
        
        categorical_cols = ['protocol', 'flags']
        
        for col in categorical_cols:
            if col in df.columns:
                if fit:
                    self.label_encoders[col] = LabelEncoder()
                    df[f'{col}_encoded'] = self.label_encoders[col].fit_transform(df[col].astype(str))
                else:
                    if col in self.label_encoders:
                        # Handle unseen labels
                        df[f'{col}_encoded'] = df[col].astype(str).apply(
                            lambda x: self.label_encoders[col].transform([x])[0] 
                            if x in self.label_encoders[col].classes_ else -1
                        )
        
        return df
    
    def scale_features(self, df: pd.DataFrame, feature_cols: list, fit: bool = True) -> pd.DataFrame:
        """Scale numerical features"""
        logger.info("Scaling features...")
        
        scaling_method = self.config['features'].get('scaling', 'standard')
        
        if fit:
            if scaling_method == 'standard':
                self.scaler = StandardScaler()
            elif scaling_method == 'minmax':
                self.scaler = MinMaxScaler()
            else:
                self.scaler = StandardScaler()
            
            df[feature_cols] = self.scaler.fit_transform(df[feature_cols])
        else:
            if self.scaler is not None:
                df[feature_cols] = self.scaler.transform(df[feature_cols])
        
        return df
    
    def engineer_features(self, df: pd.DataFrame, fit: bool = True) -> pd.DataFrame:
        """Complete feature engineering pipeline"""
        logger.info("Starting feature engineering pipeline...")
        
        # Make a copy to avoid modifying original
        df = df.copy()
        
        # Extract features
        df = self.extract_temporal_features(df)
        df = self.extract_statistical_features(df)
        df = self.extract_connection_features(df)
        df = self.extract_protocol_features(df)
        df = self.extract_ip_features(df)
        df = self.encode_categorical_features(df, fit=fit)
        
        # Handle infinite and NaN values
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        df.fillna(0, inplace=True)
        
        logger.info(f"Feature engineering complete. Total features: {len(df.columns)}")
        
        return df
    
    def get_feature_columns(self) -> list:
        """Get list of feature columns for ML"""
        feature_cols = [
            # Numerical features
            'bytes', 'src_port', 'dst_port', 'duration', 'packet_count',
            
            # Engineered features
            'byte_rate', 'packets_per_second', 'avg_packet_size',
            'src_port_entropy', 'dst_port_entropy',
            'src_ip_frequency', 'dst_ip_frequency',
            'unique_dst_per_src', 'unique_src_per_dst',
            'protocol_diversity', 'is_common_port', 'is_high_port',
            
            # Temporal features
            'time_hour', 'time_day', 'time_weekday', 'time_month',
            'hour_sin', 'hour_cos', 'weekday_sin', 'weekday_cos',
            
            # IP features
            'src_is_internal', 'dst_is_internal',
            'is_internal_to_external', 'is_external_to_internal',
            
            # Encoded features
            'protocol_encoded', 'flags_encoded'
        ]
        
        return feature_cols
    
    def save_preprocessors(self, output_dir: str):
        """Save label encoders and scaler"""
        os.makedirs(output_dir, exist_ok=True)
        
        joblib.dump(self.label_encoders, f"{output_dir}/label_encoders.pkl")
        joblib.dump(self.scaler, f"{output_dir}/scaler.pkl")
        logger.info(f"Preprocessors saved to {output_dir}")
    
    def load_preprocessors(self, input_dir: str):
        """Load label encoders and scaler"""
        self.label_encoders = joblib.load(f"{input_dir}/label_encoders.pkl")
        self.scaler = joblib.load(f"{input_dir}/scaler.pkl")
        logger.info(f"Preprocessors loaded from {input_dir}")


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Feature engineering for network logs')
    parser.add_argument('--input', type=str, required=True, help='Input CSV file')
    parser.add_argument('--output', type=str, required=True, help='Output CSV file')
    parser.add_argument('--config', type=str, default='config.yaml', help='Configuration file')
    parser.add_argument('--save-preprocessors', type=str, help='Directory to save preprocessors')
    
    args = parser.parse_args()
    
    # Load data
    logger.info(f"Loading data from {args.input}...")
    df = pd.read_csv(args.input)
    
    # Engineer features
    engineer = FeatureEngineer(args.config)
    df_engineered = engineer.engineer_features(df, fit=True)
    
    # Get feature columns
    feature_cols = engineer.get_feature_columns()
    
    # Scale features
    df_engineered = engineer.scale_features(df_engineered, feature_cols, fit=True)
    
    # Save preprocessors
    if args.save_preprocessors:
        engineer.save_preprocessors(args.save_preprocessors)
    
    # Save engineered data
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    df_engineered.to_csv(args.output, index=False)
    logger.info(f"Engineered features saved to {args.output}")
    
    # Display feature info
    logger.info(f"\nFeature columns ({len(feature_cols)}):")
    for col in feature_cols:
        print(f"  - {col}")


if __name__ == "__main__":
    main()

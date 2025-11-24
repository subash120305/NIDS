#!/bin/bash

# NIDS Quick Start Script
# This script sets up and runs the complete NIDS pipeline

echo "========================================="
echo "🛡️  NIDS Quick Start"
echo "========================================="
echo ""

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is not installed. Please install Python 3.8 or higher."
    exit 1
fi

echo "✅ Python 3 found: $(python3 --version)"
echo ""

# Create virtual environment
echo "📦 Creating virtual environment..."
python3 -m venv venv

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "📥 Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

echo ""
echo "✅ Setup complete!"
echo ""

# Ask user what to do
echo "What would you like to do?"
echo "1) Run complete pipeline (generate data, train models, detect, visualize)"
echo "2) Generate sample data only"
echo "3) Train models on existing data"
echo "4) Run detection on existing data"
echo "5) Exit"
echo ""
read -p "Enter your choice (1-5): " choice

case $choice in
    1)
        echo ""
        echo "🚀 Running complete pipeline..."
        python3 run_pipeline.py --num-logs 10000
        ;;
    2)
        echo ""
        echo "📊 Generating sample data..."
        python3 data_generator.py --num-logs 10000 --output data/network_logs.csv
        ;;
    3)
        echo ""
        echo "🤖 Training models..."
        python3 train_models.py --data data/train_logs.csv --output models/
        ;;
    4)
        echo ""
        echo "🔍 Running detection..."
        python3 detect_intrusions.py --input data/test_logs.csv --models models/ --output reports/detections.json
        ;;
    5)
        echo "👋 Goodbye!"
        exit 0
        ;;
    *)
        echo "❌ Invalid choice"
        exit 1
        ;;
esac

echo ""
echo "========================================="
echo "✅ Done!"
echo "========================================="
echo ""
echo "📊 Check the results in:"
echo "  - reports/dashboard.html (interactive dashboard)"
echo "  - reports/detections.json (detection results)"
echo "  - reports/ (all visualizations)"
echo ""

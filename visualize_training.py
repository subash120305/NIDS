#!/usr/bin/env python3
"""
Training Results Visualizer
Creates beautiful visualizations of model training results
"""

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
from pathlib import Path
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Set style
plt.style.use('seaborn-v0_8-darkgrid')
sns.set_palette("husl")

def create_model_comparison_chart(df, output_path):
    """Create comprehensive model comparison visualization"""
    
    # Create figure with subplots
    fig = plt.figure(figsize=(20, 12))
    
    # Define colors for each model
    colors = {
        'random_forest': '#2ecc71',
        'xgboost': '#3498db',
        'neural_network': '#9b59b6',
        'ensemble': '#e74c3c'
    }
    
    model_names = {
        'random_forest': 'Random Forest',
        'xgboost': 'XGBoost',
        'neural_network': 'Neural Network',
        'ensemble': 'Ensemble'
    }
    
    # 1. Bar chart comparison - All metrics
    ax1 = plt.subplot(2, 3, 1)
    metrics = ['accuracy', 'precision', 'recall', 'f1_score', 'roc_auc']
    x = np.arange(len(metrics))
    width = 0.2
    
    for i, (model, row) in enumerate(df.iterrows()):
        values = [row[metric] for metric in metrics]
        offset = (i - 1.5) * width
        bars = ax1.bar(x + offset, values, width, 
                       label=model_names[row['model']], 
                       color=colors[row['model']],
                       alpha=0.8,
                       edgecolor='black',
                       linewidth=1.5)
        
        # Add value labels on bars
        for bar in bars:
            height = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width()/2., height,
                    f'{height:.3f}',
                    ha='center', va='bottom', fontsize=8, fontweight='bold')
    
    ax1.set_xlabel('Metrics', fontsize=12, fontweight='bold')
    ax1.set_ylabel('Score', fontsize=12, fontweight='bold')
    ax1.set_title('Model Performance Comparison - All Metrics', fontsize=14, fontweight='bold', pad=20)
    ax1.set_xticks(x)
    ax1.set_xticklabels([m.replace('_', ' ').title() for m in metrics], rotation=45, ha='right')
    ax1.legend(loc='lower right', fontsize=10)
    ax1.set_ylim([0.92, 1.0])
    ax1.grid(True, alpha=0.3)
    
    # 2. Radar chart
    ax2 = plt.subplot(2, 3, 2, projection='polar')
    
    angles = np.linspace(0, 2 * np.pi, len(metrics), endpoint=False).tolist()
    angles += angles[:1]
    
    for model, row in df.iterrows():
        values = [row[metric] for metric in metrics]
        values += values[:1]
        ax2.plot(angles, values, 'o-', linewidth=2, label=model_names[row['model']], 
                color=colors[row['model']], markersize=8)
        ax2.fill(angles, values, alpha=0.15, color=colors[row['model']])
    
    ax2.set_xticks(angles[:-1])
    ax2.set_xticklabels([m.replace('_', ' ').title() for m in metrics], fontsize=10)
    ax2.set_ylim(0.92, 1.0)
    ax2.set_title('Performance Radar Chart', fontsize=14, fontweight='bold', pad=20)
    ax2.legend(loc='upper right', bbox_to_anchor=(1.3, 1.1), fontsize=9)
    ax2.grid(True)
    
    # 3. Heatmap
    ax3 = plt.subplot(2, 3, 3)
    heatmap_data = df[metrics].values
    im = ax3.imshow(heatmap_data, cmap='RdYlGn', aspect='auto', vmin=0.92, vmax=1.0)
    
    ax3.set_xticks(np.arange(len(metrics)))
    ax3.set_yticks(np.arange(len(df)))
    ax3.set_xticklabels([m.replace('_', ' ').title() for m in metrics], rotation=45, ha='right')
    ax3.set_yticklabels([model_names[m] for m in df['model']])
    
    # Add text annotations
    for i in range(len(df)):
        for j in range(len(metrics)):
            text = ax3.text(j, i, f'{heatmap_data[i, j]:.4f}',
                          ha="center", va="center", color="black", fontsize=9, fontweight='bold')
    
    ax3.set_title('Performance Heatmap', fontsize=14, fontweight='bold', pad=20)
    plt.colorbar(im, ax=ax3, label='Score')
    
    # 4. Individual metric comparison - Accuracy
    ax4 = plt.subplot(2, 3, 4)
    model_list = [model_names[m] for m in df['model']]
    accuracy_values = df['accuracy'].values
    bars = ax4.barh(model_list, accuracy_values, 
                    color=[colors[m] for m in df['model']],
                    alpha=0.8, edgecolor='black', linewidth=2)
    
    for i, (bar, val) in enumerate(zip(bars, accuracy_values)):
        ax4.text(val, i, f'  {val:.4f}', va='center', fontsize=11, fontweight='bold')
    
    ax4.set_xlabel('Accuracy Score', fontsize=12, fontweight='bold')
    ax4.set_title('Accuracy Comparison', fontsize=14, fontweight='bold', pad=20)
    ax4.set_xlim([0.92, 1.0])
    ax4.grid(True, alpha=0.3, axis='x')
    
    # 5. F1-Score vs ROC-AUC scatter
    ax5 = plt.subplot(2, 3, 5)
    for model, row in df.iterrows():
        ax5.scatter(row['f1_score'], row['roc_auc'], 
                   s=500, alpha=0.6, 
                   color=colors[row['model']],
                   edgecolors='black', linewidth=2,
                   label=model_names[row['model']])
        ax5.annotate(model_names[row['model']], 
                    (row['f1_score'], row['roc_auc']),
                    xytext=(5, 5), textcoords='offset points',
                    fontsize=10, fontweight='bold')
    
    ax5.set_xlabel('F1-Score', fontsize=12, fontweight='bold')
    ax5.set_ylabel('ROC-AUC', fontsize=12, fontweight='bold')
    ax5.set_title('F1-Score vs ROC-AUC', fontsize=14, fontweight='bold', pad=20)
    ax5.grid(True, alpha=0.3)
    ax5.legend(fontsize=9)
    
    # 6. Ranking table
    ax6 = plt.subplot(2, 3, 6)
    ax6.axis('tight')
    ax6.axis('off')
    
    # Calculate rankings
    rankings = []
    for metric in metrics:
        ranked = df.sort_values(metric, ascending=False)
        rankings.append([model_names[m] for m in ranked['model']])
    
    table_data = []
    table_data.append(['Rank'] + [m.replace('_', ' ').title() for m in metrics])
    
    for i in range(len(df)):
        row = [f'#{i+1}']
        for j in range(len(metrics)):
            model = rankings[j][i]
            # Add medal emojis for top 3
            if i == 0:
                row.append(f'🥇 {model}')
            elif i == 1:
                row.append(f'🥈 {model}')
            elif i == 2:
                row.append(f'🥉 {model}')
            else:
                row.append(model)
        table_data.append(row)
    
    table = ax6.table(cellText=table_data, cellLoc='center', loc='center',
                     colWidths=[0.1] + [0.18]*len(metrics))
    table.auto_set_font_size(False)
    table.set_fontsize(9)
    table.scale(1, 2)
    
    # Style header row
    for i in range(len(metrics) + 1):
        table[(0, i)].set_facecolor('#34495e')
        table[(0, i)].set_text_props(weight='bold', color='white')
    
    # Style rank column
    for i in range(1, len(df) + 1):
        table[(i, 0)].set_facecolor('#ecf0f1')
        table[(i, 0)].set_text_props(weight='bold')
    
    ax6.set_title('Model Rankings by Metric', fontsize=14, fontweight='bold', pad=20)
    
    # Overall title
    fig.suptitle('🛡️ NIDS Model Training Results - Comprehensive Analysis 🛡️', 
                fontsize=18, fontweight='bold', y=0.98)
    
    plt.tight_layout(rect=[0, 0.03, 1, 0.96])
    plt.savefig(output_path, dpi=300, bbox_inches='tight', facecolor='white')
    logger.info(f"Model comparison chart saved to {output_path}")
    plt.close()


def create_summary_image(df, output_path):
    """Create a summary card image"""
    
    fig, ax = plt.subplots(figsize=(12, 8), facecolor='#2c3e50')
    ax.set_facecolor('#34495e')
    ax.axis('off')
    
    # Title
    ax.text(0.5, 0.95, '🛡️ NIDS Training Results Summary 🛡️', 
           ha='center', va='top', fontsize=24, fontweight='bold', 
           color='white', transform=ax.transAxes)
    
    # Best model
    best_model_idx = df['accuracy'].idxmax()
    best_model = df.loc[best_model_idx]
    
    model_names = {
        'random_forest': 'Random Forest',
        'xgboost': 'XGBoost',
        'neural_network': 'Neural Network',
        'ensemble': 'Ensemble'
    }
    
    # Best model section
    y_pos = 0.80
    ax.text(0.5, y_pos, f"🏆 Best Model: {model_names[best_model['model']]}", 
           ha='center', va='center', fontsize=20, fontweight='bold', 
           color='#f39c12', transform=ax.transAxes)
    
    # Metrics for best model
    y_pos = 0.65
    metrics_text = f"""
    Accuracy:  {best_model['accuracy']:.2%}
    Precision: {best_model['precision']:.2%}
    Recall:    {best_model['recall']:.2%}
    F1-Score:  {best_model['f1_score']:.2%}
    ROC-AUC:   {best_model['roc_auc']:.4f}
    """
    
    ax.text(0.5, y_pos, metrics_text, 
           ha='center', va='top', fontsize=16, 
           color='#ecf0f1', transform=ax.transAxes,
           family='monospace', fontweight='bold')
    
    # All models comparison
    y_pos = 0.30
    ax.text(0.5, y_pos, 'All Models Performance', 
           ha='center', va='center', fontsize=18, fontweight='bold', 
           color='#3498db', transform=ax.transAxes)
    
    # Create mini table
    y_pos = 0.05
    table_text = "Model                Accuracy    F1-Score    ROC-AUC\n"
    table_text += "─" * 60 + "\n"
    
    for _, row in df.iterrows():
        model_name = model_names[row['model']].ljust(20)
        table_text += f"{model_name} {row['accuracy']:.4f}      {row['f1_score']:.4f}      {row['roc_auc']:.4f}\n"
    
    ax.text(0.5, y_pos, table_text, 
           ha='center', va='bottom', fontsize=12, 
           color='#ecf0f1', transform=ax.transAxes,
           family='monospace')
    
    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches='tight', facecolor='#2c3e50')
    logger.info(f"Summary image saved to {output_path}")
    plt.close()


def main():
    """Main function"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Visualize training results')
    parser.add_argument('--input', type=str, default='models/training_results.csv',
                       help='Input CSV file with training results')
    parser.add_argument('--output-dir', type=str, default='reports/',
                       help='Output directory for visualizations')
    
    args = parser.parse_args()
    
    # Create output directory
    Path(args.output_dir).mkdir(parents=True, exist_ok=True)
    
    # Load data
    logger.info(f"Loading training results from {args.input}...")
    df = pd.read_csv(args.input)
    
    logger.info(f"\nTraining Results:")
    print(df.to_string(index=False))
    
    # Create visualizations
    logger.info("\nGenerating visualizations...")
    
    # 1. Comprehensive comparison chart
    create_model_comparison_chart(df, f"{args.output_dir}/model_comparison.png")
    
    # 2. Summary card
    create_summary_image(df, f"{args.output_dir}/training_summary.png")
    
    logger.info(f"\n✅ All visualizations saved to {args.output_dir}/")
    logger.info(f"   • model_comparison.png - Comprehensive analysis")
    logger.info(f"   • training_summary.png - Summary card")
    
    print("\n" + "="*70)
    print("TRAINING RESULTS VISUALIZATION COMPLETE!")
    print("="*70)
    print(f"\nView the results:")
    print(f"  open {args.output_dir}/model_comparison.png")
    print(f"  open {args.output_dir}/training_summary.png")
    print("="*70)


if __name__ == "__main__":
    main()

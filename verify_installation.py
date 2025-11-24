#!/usr/bin/env python3
"""
Installation Verification Script
Checks if all dependencies are properly installed
"""

import sys
import importlib
from colorama import Fore, Style, init

# Initialize colorama
try:
    init(autoreset=True)
except:
    pass

def print_header():
    """Print header"""
    print("\n" + "="*70)
    print("🛡️  NIDS Installation Verification")
    print("="*70 + "\n")

def check_python_version():
    """Check Python version"""
    print("Checking Python version...", end=" ")
    version = sys.version_info
    if version.major >= 3 and version.minor >= 8:
        print(f"✅ Python {version.major}.{version.minor}.{version.micro}")
        return True
    else:
        print(f"❌ Python {version.major}.{version.minor}.{version.micro} (Need 3.8+)")
        return False

def check_package(package_name, import_name=None):
    """Check if a package is installed"""
    if import_name is None:
        import_name = package_name
    
    try:
        module = importlib.import_module(import_name)
        version = getattr(module, '__version__', 'unknown')
        print(f"  ✅ {package_name:20s} {version}")
        return True
    except ImportError:
        print(f"  ❌ {package_name:20s} NOT INSTALLED")
        return False

def check_all_dependencies():
    """Check all required dependencies"""
    print("\nChecking required packages:\n")
    
    packages = [
        ('numpy', 'numpy'),
        ('pandas', 'pandas'),
        ('scikit-learn', 'sklearn'),
        ('xgboost', 'xgboost'),
        ('tensorflow', 'tensorflow'),
        ('matplotlib', 'matplotlib'),
        ('seaborn', 'seaborn'),
        ('plotly', 'plotly'),
        ('scipy', 'scipy'),
        ('imbalanced-learn', 'imblearn'),
        ('pyyaml', 'yaml'),
        ('tqdm', 'tqdm'),
        ('joblib', 'joblib'),
        ('colorama', 'colorama'),
    ]
    
    results = []
    for package_name, import_name in packages:
        results.append(check_package(package_name, import_name))
    
    return all(results)

def check_project_files():
    """Check if all project files exist"""
    print("\n\nChecking project files:\n")
    
    import os
    
    files = [
        'config.yaml',
        'data_generator.py',
        'feature_engineering.py',
        'train_models.py',
        'detect_intrusions.py',
        'mitre_mapper.py',
        'visualize_results.py',
        'evaluate_models.py',
        'run_pipeline.py',
        'demo.py',
        'requirements.txt',
        'README.md',
    ]
    
    results = []
    for file in files:
        exists = os.path.exists(file)
        status = "✅" if exists else "❌"
        print(f"  {status} {file}")
        results.append(exists)
    
    return all(results)

def check_directories():
    """Check if required directories exist"""
    print("\n\nChecking directories:\n")
    
    import os
    
    directories = ['data', 'models', 'reports', 'logs']
    
    results = []
    for directory in directories:
        exists = os.path.isdir(directory)
        status = "✅" if exists else "❌"
        print(f"  {status} {directory}/")
        results.append(exists)
    
    return all(results)

def print_summary(python_ok, packages_ok, files_ok, dirs_ok):
    """Print summary"""
    print("\n" + "="*70)
    print("VERIFICATION SUMMARY")
    print("="*70 + "\n")
    
    all_ok = python_ok and packages_ok and files_ok and dirs_ok
    
    print(f"  Python Version:    {'✅ PASS' if python_ok else '❌ FAIL'}")
    print(f"  Dependencies:      {'✅ PASS' if packages_ok else '❌ FAIL'}")
    print(f"  Project Files:     {'✅ PASS' if files_ok else '❌ FAIL'}")
    print(f"  Directories:       {'✅ PASS' if dirs_ok else '❌ FAIL'}")
    
    print("\n" + "="*70)
    
    if all_ok:
        print("✅ ALL CHECKS PASSED! System is ready to use.")
        print("\nNext steps:")
        print("  1. Run demo:           python3 demo.py")
        print("  2. Run pipeline:       python3 run_pipeline.py")
        print("  3. Read usage guide:   cat USAGE.md")
    else:
        print("❌ SOME CHECKS FAILED!")
        print("\nTo fix:")
        if not packages_ok:
            print("  Install dependencies:  pip install -r requirements.txt")
        if not dirs_ok:
            print("  Create directories:    mkdir -p data models reports logs")
    
    print("="*70 + "\n")
    
    return all_ok

def main():
    """Main verification function"""
    print_header()
    
    python_ok = check_python_version()
    packages_ok = check_all_dependencies()
    files_ok = check_project_files()
    dirs_ok = check_directories()
    
    all_ok = print_summary(python_ok, packages_ok, files_ok, dirs_ok)
    
    sys.exit(0 if all_ok else 1)

if __name__ == "__main__":
    main()

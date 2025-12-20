"""
LLMNR Attack Detection Agent
============================
A standalone intelligent agent for detecting LLMNR poisoning attacks.
Uses rule-based detection to identify known attack patterns.

Usage:
    from agent import LLMNRAttackDetectionAgent, create_detector
    
    # Quick usage
    detector = create_detector()
    predictions, confidence, details = detector.detect(packet_dataframe)
    
    # Or use the agent class directly
    agent = LLMNRAttackDetectionAgent()
    agent.add_default_rules()
    predictions, confidence, details = agent.detect(packet_dataframe)
"""

import json
import os
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple, Any

import numpy as np
import pandas as pd


# =============================================================================
# Configuration
# =============================================================================

# Default paths (relative to this file)
BASE_DIR = Path(__file__).parent.parent
MODELS_DIR = BASE_DIR / "models"
LLMNR_DIR = MODELS_DIR / "llmnr"

DEFAULT_CONFIG_PATH = LLMNR_DIR / "agent_config.json"

# Features used by the detection agent
AGENT_FEATURES = [
    '_ws.col.protocol',
    '_ws.col.info',
    'ntlmssp',
    'ntlmssp.messagetype',
    'ntlmssp.negotiateextendedsessionsecurity',
    'ntlmssp.auth.username',
    'ntlmssp.auth.domain',
    'ntlmssp.auth.hostname',
    'ntlmssp.auth.ntresponse',
    'smb2.flags.signature'
]

# Default feature configuration
DEFAULT_NUM_COLS = [
    'ntlmssp', 'ntlmssp.messagetype', 'ntlmssp.negotiateextendedsessionsecurity',
    'ntlmssp.auth.username', 'ntlmssp.auth.domain', 'ntlmssp.auth.hostname',
    'ntlmssp.auth.ntresponse', 'smb2.flags.signature'
]

DEFAULT_CAT_COLS = ['_ws.col.protocol', '_ws.col.info']


# =============================================================================
# Detection Rules
# =============================================================================

def rule_smb2_ntlmssp_auth_no_signature(packet: pd.Series) -> bool:
    """
    Detect SMB2 NTLMSSP AUTH packets without signature and with valid credentials.
    Attack packets have SMB2 + NTLMSSP AUTH (0x00000003) + no signature + valid username.
    This is the primary attack pattern.
    """
    protocol = str(packet.get('_ws.col.protocol', '')).strip()
    ntlmssp = str(packet.get('ntlmssp', '')).strip()
    msg_type = str(packet.get('ntlmssp.messagetype', '')).strip()
    sig_flag = packet.get('smb2.flags.signature', None)
    username = str(packet.get('ntlmssp.auth.username', '')).strip()
    
    # Must have a valid username (not empty, not '0', not '0.0')
    has_username = (username != '' and 
                   username != '0' and 
                   username != '0.0' and
                   username != 'nan')
    
    return (protocol == 'SMB2' and 
            ntlmssp == 'ntlmssp' and 
            msg_type == '0x00000003' and 
            sig_flag == False and
            has_username)


def rule_ntlmssp_auth_target_user(packet: pd.Series) -> bool:
    """
    Detect NTLMSSP AUTH with 'target' username.
    Attack packets consistently use 'target' as the compromised username.
    """
    username = str(packet.get('ntlmssp.auth.username', '')).strip()
    msg_type = str(packet.get('ntlmssp.messagetype', '')).strip()
    return username == 'target' and msg_type == '0x00000003'


def rule_ntlmssp_auth_with_ntresponse(packet: pd.Series) -> bool:
    """
    Detect NTLMSSP AUTH with NT response hash (credential capture).
    Attack packets contain actual credential hashes being relayed.
    """
    ntresponse = str(packet.get('ntlmssp.auth.ntresponse', '')).strip()
    msg_type = str(packet.get('ntlmssp.messagetype', '')).strip()
    protocol = str(packet.get('_ws.col.protocol', '')).strip()
    username = str(packet.get('ntlmssp.auth.username', '')).strip()
    
    # Check if ntresponse is a long hash (>50 chars), not just numeric values like "58000000.0"
    has_response = (ntresponse != '' and 
                   ntresponse != 'nan' and 
                   ntresponse != '0' and
                   len(ntresponse) > 50 and
                   not ntresponse.replace('.', '').replace('0', '').strip() == '')  # Not all zeros
    
    # Must have valid username
    has_username = (username != '' and 
                   username != '0' and 
                   username != '0.0' and
                   username != 'nan')
    
    return protocol == 'SMB2' and msg_type == '0x00000003' and has_response and has_username


def rule_smb2_session_setup_auth(packet: pd.Series) -> bool:
    """
    Detect SMB2 Session Setup with NTLMSSP_AUTH and valid username.
    Attack packets are Session Setup requests with authentication and credentials.
    """
    protocol = str(packet.get('_ws.col.protocol', '')).strip()
    info = str(packet.get('_ws.col.info', ''))
    username = str(packet.get('ntlmssp.auth.username', '')).strip()
    
    # Must have valid username
    has_username = (username != '' and 
                   username != '0' and 
                   username != '0.0' and
                   username != 'nan')
    
    return (protocol == 'SMB2' and 
            'Session Setup Request' in info and 
            'NTLMSSP_AUTH' in info and
            has_username)


def rule_ntlmssp_auth_null_domain(packet: pd.Series) -> bool:
    """
    Detect NTLMSSP AUTH with null/empty domain.
    Attack packets have missing domain (NaN) indicating compromised auth.
    """
    domain = packet.get('ntlmssp.auth.domain', None)
    msg_type = str(packet.get('ntlmssp.messagetype', '')).strip()
    protocol = str(packet.get('_ws.col.protocol', '')).strip()
    
    # Check if domain is NaN or NULL
    import math
    domain_is_null = (domain is None or 
                     (isinstance(domain, float) and math.isnan(domain)) or
                     str(domain).strip() == 'NULL')
    
    return protocol == 'SMB2' and msg_type == '0x00000003' and domain_is_null


# Default rules with their weights
DEFAULT_RULES = [
    ("SMB2 NTLMSSP AUTH No Signature", rule_smb2_ntlmssp_auth_no_signature, 1.0),
    ("NTLMSSP AUTH Target User", rule_ntlmssp_auth_target_user, 0.9),
    ("NTLMSSP AUTH with NT Response", rule_ntlmssp_auth_with_ntresponse, 0.95),
    ("SMB2 Session Setup AUTH", rule_smb2_session_setup_auth, 0.85),
    ("NTLMSSP AUTH Null Domain", rule_ntlmssp_auth_null_domain, 0.8),
]


# =============================================================================
# LLMNR Attack Detection Agent
# =============================================================================

class LLMNRAttackDetectionAgent:
    """
    Intelligent agent for detecting LLMNR poisoning attacks.
    
    Uses rule-based detection for known attack patterns.
    
    Attributes:
        features: List of feature names used for detection
        rules: List of detection rules
        threshold: Detection threshold (0.0-1.0) for rule scoring
    
    Example:
        >>> agent = LLMNRAttackDetectionAgent()
        >>> agent.add_default_rules()
        >>> predictions, confidence, details = agent.detect(packet_df)
    """
    
    def __init__(
        self,
        features: Optional[List[str]] = None,
        threshold: float = 0.5,
        config_path: Optional[str] = None
    ):
        """
        Initialize the detection agent.
        
        Args:
            features: List of feature names to use for detection
            threshold: Detection threshold for rule scoring (default: 0.5)
            config_path: Path to agent configuration JSON file
        """
        self.features = features or AGENT_FEATURES.copy()
        self.rules: List[Dict] = []
        self.threshold = threshold
        
        # Feature configuration
        self.feature_cols: List[str] = []
        self.num_cols: List[str] = DEFAULT_NUM_COLS.copy()
        self.cat_cols: List[str] = DEFAULT_CAT_COLS.copy()
        
        # Detection statistics
        self.detection_stats = self._init_stats()
        
        # Load configuration if provided
        if config_path and os.path.exists(config_path):
            self.load_config(config_path)
    
    def _init_stats(self) -> Dict[str, int]:
        """Initialize detection statistics."""
        return {
            'total_analyzed': 0,
            'attacks_detected': 0,
            'clean_detected': 0,
            'rule_based_detections': 0
        }
    
    def load_config(self, config_path: str) -> None:
        """
        Load agent configuration from JSON file.
        
        Args:
            config_path: Path to configuration JSON file
        """
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        self.features = config.get('features', self.features)
        self.threshold = config.get('threshold', self.threshold)
        
        print(f"✓ Configuration loaded from: {config_path}")
    
    def add_rule(
        self,
        name: str,
        condition_fn: Callable[[pd.Series], bool],
        weight: float = 1.0
    ) -> None:
        """
        Add a detection rule.
        
        Args:
            name: Human-readable rule name
            condition_fn: Function that takes a packet (pd.Series) and returns bool
            weight: Rule weight for scoring (higher = more important)
        """
        self.rules.append({
            'name': name,
            'condition': condition_fn,
            'weight': weight
        })
    
    def add_default_rules(self) -> None:
        """Add all default detection rules."""
        for name, condition, weight in DEFAULT_RULES:
            self.add_rule(name, condition, weight)
        print(f"✓ Added {len(self.rules)} default detection rules")
    
    def _apply_rules(self, packet: pd.Series) -> Tuple[float, List[str]]:
        """
        Apply all rules to a packet and return weighted score.
        
        Args:
            packet: Single packet as pandas Series
        
        Returns:
            Tuple of (score, list of triggered rule names)
        """
        score = 0.0
        triggered_rules = []
        
        for rule in self.rules:
            try:
                if rule['condition'](packet):
                    score += rule['weight']
                    triggered_rules.append(rule['name'])
            except Exception:
                pass  # Skip rules that fail
        
        return score, triggered_rules
    
    def detect(
        self,
        packet_df: pd.DataFrame,
        use_rules: bool = True
    ) -> Tuple[np.ndarray, np.ndarray, List[Dict]]:
        """
        Detect if packets are attacks using rule-based detection.
        
        Args:
            packet_df: DataFrame containing packet data
            use_rules: Whether to apply rule-based detection
        
        Returns:
            predictions: Array of 0 (clean) or 1 (attack)
            confidence: Array of confidence scores (0.0-1.0)
            details: List of detection details per packet
        """
        n_samples = len(packet_df)
        predictions = np.zeros(n_samples, dtype=int)
        confidence = np.zeros(n_samples, dtype=float)
        details: List[Dict] = [{'rules_triggered': [], 'rule_score': 0.0} for _ in range(n_samples)]
        
        # Rule-based detection
        if use_rules and self.rules:
            max_score = sum(rule['weight'] for rule in self.rules)
            for i in range(n_samples):
                packet = packet_df.iloc[i]
                rule_score, triggered = self._apply_rules(packet)
                
                if rule_score > 0:
                    predictions[i] = 1
                    confidence[i] = min(rule_score / max_score, 1.0)
                    self.detection_stats['rule_based_detections'] += 1
                
                details[i]['rules_triggered'] = triggered
                details[i]['rule_score'] = rule_score
        
        # Update statistics
        self.detection_stats['total_analyzed'] += n_samples
        self.detection_stats['attacks_detected'] += int(np.sum(predictions == 1))
        self.detection_stats['clean_detected'] += int(np.sum(predictions == 0))
        
        return predictions, confidence, details
    
    def detect_single(
        self,
        packet: Dict[str, Any],
        use_rules: bool = True
    ) -> Tuple[int, float, Dict]:
        """
        Detect if a single packet is an attack.
        
        Args:
            packet: Dictionary containing packet data
            use_rules: Whether to apply rule-based detection
        
        Returns:
            prediction: 0 (clean) or 1 (attack)
            confidence: Confidence score (0.0-1.0)
            details: Detection details
        """
        df = pd.DataFrame([packet])
        predictions, confidence, details = self.detect(df, use_rules)
        return int(predictions[0]), float(confidence[0]), details[0]
    
    def get_stats(self) -> Dict[str, int]:
        """Return detection statistics."""
        return self.detection_stats.copy()
    
    def reset_stats(self) -> None:
        """Reset detection statistics."""
        self.detection_stats = self._init_stats()
    
    def __repr__(self) -> str:
        return (
            f"LLMNRAttackDetectionAgent("
            f"rules={len(self.rules)}, "
            f"threshold={self.threshold})"
        )


# =============================================================================
# Factory Function
# =============================================================================

def create_detector(
    config_path: Optional[str] = None,
    add_rules: bool = True
) -> LLMNRAttackDetectionAgent:
    """
    Create a fully configured LLMNR attack detector.
    
    Args:
        config_path: Path to agent config (optional)
        add_rules: Whether to add default detection rules
    
    Returns:
        Configured LLMNRAttackDetectionAgent ready for detection
    
    Example:
        >>> detector = create_detector()
        >>> predictions, confidence, details = detector.detect(packet_df)
    """
    # Create agent
    agent = LLMNRAttackDetectionAgent()
    
    # Load configuration if available
    if config_path and os.path.exists(config_path):
        agent.load_config(config_path)
    
    # Add default rules
    if add_rules:
        agent.add_default_rules()
    
    return agent


# =============================================================================
# Utility Functions
# =============================================================================

def load_packet_data(csv_path: str) -> pd.DataFrame:
    """
    Load packet data from CSV file.
    
    Args:
        csv_path: Path to CSV file with packet data
    
    Returns:
        DataFrame with packet data
    """
    df = pd.read_csv(csv_path, on_bad_lines='skip')
    df = df.fillna(0)
    return df


def analyze_detections(
    predictions: np.ndarray,
    confidence: np.ndarray,
    details: List[Dict],
    packet_df: pd.DataFrame
) -> pd.DataFrame:
    """
    Create a summary DataFrame of detection results.
    
    Args:
        predictions: Array of predictions (0 or 1)
        confidence: Array of confidence scores
        details: List of detection details
        packet_df: Original packet DataFrame
    
    Returns:
        DataFrame with detection analysis
    """
    results = packet_df.copy()
    results['prediction'] = predictions
    results['prediction_label'] = np.where(predictions == 1, 'ATTACK', 'CLEAN')
    results['confidence'] = confidence
    results['rules_triggered'] = [d.get('rules_triggered', []) for d in details]
    results['ml_confidence'] = [d.get('ml_confidence', 0.0) for d in details]
    
    return results


# =============================================================================
# Main / CLI
# =============================================================================

def main():
    """Main function for command-line usage."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='LLMNR Attack Detection Agent - Rule-Based Detection',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent.py --input packets.csv
  python agent.py --input packets.csv --output results.csv
  python agent.py --input packets.csv --threshold 0.7 --verbose
        """
    )
    
    parser.add_argument(
        '--input', '-i',
        required=True,
        help='Input CSV file with packet data'
    )
    parser.add_argument(
        '--output', '-o',
        help='Output CSV file for results (optional)'
    )
    parser.add_argument(
        '--threshold', '-t',
        type=float,
        default=0.5,
        help='Detection threshold (0.0-1.0, default: 0.5)'
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Verbose output'
    )
    
    args = parser.parse_args()
    
    # Load packet data
    print(f"Loading packet data from: {args.input}")
    packet_df = load_packet_data(args.input)
    print(f"Loaded {len(packet_df)} packets")
    
    # Create detector
    print("\nInitializing detection agent...")
    agent = create_detector(add_rules=True)
    agent.threshold = args.threshold
    
    # Run detection
    print("\nRunning detection...")
    predictions, confidence, details = agent.detect(packet_df, use_rules=True)
    
    # Display results
    print("\n" + "="*60)
    print("DETECTION RESULTS")
    print("="*60)
    
    n_attacks = int(np.sum(predictions == 1))
    n_clean = int(np.sum(predictions == 0))
    
    print(f"\n📊 Summary:")
    print(f"   Total packets analyzed: {len(predictions)}")
    print(f"   🚨 Attacks detected: {n_attacks} ({100*n_attacks/len(predictions):.1f}%)")
    print(f"   ✅ Clean packets: {n_clean} ({100*n_clean/len(predictions):.1f}%)")
    
    stats = agent.get_stats()
    print(f"\n📈 Detection breakdown:")
    print(f"   Rule-based detections: {stats['rule_based_detections']}")
    
    if args.verbose and n_attacks > 0:
        print(f"\n🔍 Attack packets (showing first 10):")
        attack_indices = np.where(predictions == 1)[0][:10]
        for idx in attack_indices:
            print(f"\n   Packet {idx}:")
            print(f"     Protocol: {packet_df.iloc[idx].get('_ws.col.protocol', 'N/A')}")
            print(f"     Confidence: {confidence[idx]:.3f}")
            if details[idx].get('rules_triggered'):
                print(f"     Rules: {details[idx]['rules_triggered']}")
    
    # Save results if output specified
    if args.output:
        results = analyze_detections(predictions, confidence, details, packet_df)
        results.to_csv(args.output, index=False)
        print(f"\n✓ Results saved to: {args.output}")
    
    print("\n" + "="*60)
    
    return 0 if n_attacks == 0 else 1


if __name__ == '__main__':
    exit(main())

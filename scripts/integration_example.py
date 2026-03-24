"""
Integration Example: Using SOC Log Filter in Log Processing Pipeline

This demonstrates how to integrate the production-grade SOC filter
into an existing log ingestion and processing system.
"""

import json
import logging
from datetime import datetime
from typing import List, Dict, Any
from log_filter_soc import SOCLogFilter, detect_brute_force_attack, detect_privilege_escalation_chain


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(levelname)-8s | %(message)s'
)
logger = logging.getLogger(__name__)


class LogProcessingPipeline:
    """
    Example log processing pipeline with SOC filtering integrated.
    
    Workflow:
    1. Ingest raw logs
    2. Parse to structured format
    3. Apply SOC filter (whitelist/blacklist)
    4. Detect attack patterns
    5. Output to SIEM/alerting system
    """
    
    def __init__(self, max_logs_per_batch: int = 1000):
        self.filter = SOCLogFilter(verbosity=1)
        self.max_logs_per_batch = max_logs_per_batch
        self.processed_count = 0
        self.alert_count = 0
    
    def parse_syslog_entry(self, raw_line: str) -> Dict[str, Any]:
        """
        Parse a raw syslog line into structured format.
        
        Expected format:
        Jan 15 14:30:45 server01 sshd[12345]: Accepted password for user alice from 192.168.1.100
        
        Returns:
            Dict with keys: timestamp, hostname, process_name, message, etc.
        """
        try:
            # Simple syslog parsing (production systems use proper parsers)
            parts = raw_line.split(None, 3)  # Split on whitespace, max 4 parts
            
            if len(parts) < 4:
                return None
            
            month_day_time = ' '.join(parts[:3])
            hostname = parts[3].split()[0] if len(parts) > 3 else 'unknown'
            
            # Extract process name from message
            message = ' '.join(parts[3:])
            process_name = 'unknown'
            
            if '[' in message:
                process_name = message.split('[')[0].strip()
            elif ' ' in message:
                process_name = message.split()[0]
            
            return {
                'timestamp': datetime.now().isoformat(),
                'hostname': hostname,
                'process_name': process_name,
                'message': message,
                'raw': raw_line
            }
        except Exception as e:
            logger.warning(f"Failed to parse syslog: {e}")
            return None
    
    def enrich_log(self, log_entry: Dict[str, Any]) -> Dict[str, Any]:
        """Add additional metadata to log entry."""
        log_entry['ingestion_timestamp'] = datetime.now().isoformat()
        log_entry['source_system'] = 'syslog_ingestion'
        return log_entry
    
    def process_batch(self, raw_logs: List[str]) -> Dict[str, Any]:
        """
        Process a batch of raw log lines.
        
        Args:
            raw_logs: List of raw syslog lines
            
        Returns:
            Dict with processing results and alerts
        """
        logger.info(f"Processing batch of {len(raw_logs)} logs")
        
        # STEP 1: Parse raw logs
        parsed_logs = []
        for raw_line in raw_logs:
            parsed = self.parse_syslog_entry(raw_line)
            if parsed:
                parsed = self.enrich_log(parsed)
                parsed_logs.append(parsed)
        
        if not parsed_logs:
            logger.warning("No valid logs parsed from batch")
            return {'success': False, 'alerts': []}
        
        logger.info(f"Parsed {len(parsed_logs)} valid logs")
        
        # STEP 2: Apply SOC filter (strict whitelist)
        filtered_logs, contexts = self.filter.filter_logs(parsed_logs)
        logger.info(f"SOC filter kept {len(filtered_logs)} security events")
        
        # STEP 3: Convert contexts to alert format
        alerts = []
        for context in contexts:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'event_type': context.event_type.value,
                'severity': context.severity,
                'username': context.username,
                'source_ip': context.source_ip,
                'command': context.command,
                'hostname': context.hostname,
                'result': context.result
            }
            alerts.append(alert)
        
        # STEP 4: Detect attack patterns
        attack_alerts = []
        
        # Brute force detection
        brute_force_attacks = detect_brute_force_attack(
            [{'event_type': c.event_type, 'source_ip': c.source_ip} 
             for c in contexts],
            threshold=5
        )
        for attack in brute_force_attacks:
            attack['timestamp'] = datetime.now().isoformat()
            attack['alert_id'] = f"ATTACK_{len(attack_alerts)}"
            attack_alerts.append(attack)
            logger.warning(f"🚨 Attack detected: {attack['attack_type']} from {attack['source_ip']}")
        
        # Privilege escalation chain detection
        privesc_attacks = detect_privilege_escalation_chain(
            [{'event_type': c.event_type, 'username': c.username, 
              'timestamp': c.raw_fields.get('timestamp'), 'source_ip': c.source_ip} 
             for c in contexts]
        )
        for attack in privesc_attacks:
            attack['timestamp'] = datetime.now().isoformat()
            attack['alert_id'] = f"ATTACK_{len(attack_alerts)}"
            attack_alerts.append(attack)
            logger.warning(f"🚨 Attack detected: {attack['attack_type']} by {attack['username']}")
        
        # STEP 5: Compile results
        stats = self.filter.get_stats()
        self.processed_count += len(parsed_logs)
        self.alert_count += len(alerts) + len(attack_alerts)
        
        results = {
            'success': True,
            'batch_size': len(parsed_logs),
            'security_events': len(alerts),
            'attack_alerts': len(attack_alerts),
            'total_alerts': len(alerts) + len(attack_alerts),
            'alerts': alerts,
            'attack_alerts': attack_alerts,
            'statistics': stats,
            'total_processed': self.processed_count,
            'total_alerts_generated': self.alert_count
        }
        
        return results
    
    def output_alerts_json(self, results: Dict[str, Any], filename: str = None):
        """Output alerts to JSON file."""
        if not filename:
            filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        output_data = {
            'timestamp': datetime.now().isoformat(),
            'batch_summary': {
                'batch_size': results['batch_size'],
                'security_events_identified': results['security_events'],
                'attack_alerts': results['attack_alerts'],
            },
            'security_events': results['alerts'],
            'detected_attacks': results['attack_alerts'],
            'statistics': results['statistics']
        }
        
        with open(filename, 'w') as f:
            json.dump(output_data, f, indent=2, default=str)
        
        logger.info(f"Alerts saved to {filename}")
        return filename
    
    def output_alerts_siem_format(self, results: Dict[str, Any]) -> str:
        """
        Convert alerts to generic SIEM format (e.g., for Splunk/ELK).
        
        In production, this would format for your specific SIEM system.
        """
        siem_events = []
        
        for alert in results['alerts']:
            siem_event = {
                'event_type': 'security_alert',
                'severity': alert['severity'],
                'alert_type': alert['event_type'],
                'user': alert['username'],
                'src_ip': alert['source_ip'],
                'dest_hostname': alert['hostname'],
                'action': alert['result'],
                'command': alert['command'],
                'timestamp': alert['timestamp']
            }
            siem_events.append(json.dumps(siem_event))
        
        return '\n'.join(siem_events)


def demo_pipeline():
    """
    Demonstration of the log processing pipeline.
    """
    print("\n" + "="*70)
    print("LOG PROCESSING PIPELINE DEMONSTRATION")
    print("="*70)
    
    # Create pipeline
    pipeline = LogProcessingPipeline()
    
    # Simulated raw syslog batch (mixed security + noise)
    raw_logs = [
        "Jan 15 14:30:45 server01 systemd-resolved[1234]: query example.com",  # NOISE
        "Jan 15 14:30:46 server01 sshd[5678]: Accepted password for user alice from 192.168.1.100 port 54321 ssh2",  # SECURITY
        "Jan 15 14:30:47 server01 dbus-daemon[2222]: ActivatableService name=':1.234' activation failed",  # NOISE
        "Jan 15 14:30:48 server01 sudo[7890]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update",  # SECURITY
        "Jan 15 14:30:49 server01 rtkit-daemon[3333]: Successfully demoted thread",  # NOISE
        "Jan 15 14:30:50 server01 sshd[5679]: Failed password for invalid user admin from 192.168.1.101 port 54322 ssh2",  # SECURITY
        "Jan 15 14:30:51 server01 NetworkManager[4444]: connection activated",  # NOISE
        "Jan 15 14:30:52 server01 sshd[5680]: Failed password for invalid user root from 192.168.1.101 port 54323 ssh2",  # SECURITY (brute force)
        "Jan 15 14:30:53 server01 accounts-daemon[5555]: user changed",  # NOISE
        "Jan 15 14:30:54 server01 sshd[5681]: Failed password for invalid user ubuntu from 192.168.1.101 port 54324 ssh2",  # SECURITY (brute force)
    ]
    
    # Process batch
    results = pipeline.process_batch(raw_logs)
    
    # Print results
    print(f"\n{'BATCH PROCESSING RESULTS:':<30}")
    print(f"  Logs processed:         {results['batch_size']}")
    print(f"  Security events found:  {results['security_events']}")
    print(f"  Attack alerts:          {results['attack_alerts']}")
    print(f"  Total alerts:           {results['total_alerts']}")
    
    print(f"\n{'SECURITY EVENTS IDENTIFIED:':<30}")
    for i, alert in enumerate(results['alerts'], 1):
        print(f"\n  {i}. {alert['event_type'].upper()}")
        if alert['username']:
            print(f"     User:     {alert['username']}")
        if alert['source_ip']:
            print(f"     IP:       {alert['source_ip']}")
        if alert['command']:
            print(f"     Command:  {alert['command'][:50]}...")
        print(f"     Severity: {alert['severity']}")
    
    if results['attack_alerts']:
        print(f"\n{'ATTACK ALERTS DETECTED:':<30}")
        for i, attack in enumerate(results['attack_alerts'], 1):
            print(f"\n  {i}. 🚨 {attack['attack_type'].upper()}")
            print(f"     Severity:  {attack['severity']}")
            if attack.get('source_ip'):
                print(f"     Source IP: {attack['source_ip']}")
            if attack.get('username'):
                print(f"     Username:  {attack['username']}")
            print(f"     ⚠️  {attack['warning']}")
    
    # Output filtering statistics
    pipeline.filter.print_stats()
    
    # Example: Save alerts to JSON
    pipeline.output_alerts_json(results)
    
    # Example: Format for SIEM
    print(f"\n{'SIEM FORMAT OUTPUT:':<30}")
    siem_output = pipeline.output_alerts_siem_format(results)
    for line in siem_output.split('\n')[:3]:  # Show first 3 events
        print(line)


def integration_example():
    """
    Complete integration example showing how to use in production.
    """
    print("\n" + "="*70)
    print("PRODUCTION INTEGRATION EXAMPLE")
    print("="*70)
    
    print("""
STEP 1: Import in your log processing module
─────────────────────────────────────────────

    from scripts.log_filter_soc import SOCLogFilter, detect_brute_force_attack
    
    # Initialize filter
    soc_filter = SOCLogFilter(verbosity=1)


STEP 2: Filter incoming logs
─────────────────────────────

    # In your log ingestion handler:
    filtered_logs, contexts = soc_filter.filter_logs(incoming_logs)
    
    # Now filtered_logs contains ONLY security-relevant events
    

STEP 3: Forward to SIEM
───────────────────────

    # Send to your alerting system
    for alert in filtered_logs:
        send_to_siem(alert)
        
    # Get real-time statistics
    stats = soc_filter.get_stats()
    print(f"Total alerts generated: {stats['security_events_kept']}")


STEP 4: Monitor pipeline
────────────────────────

    # Track key metrics
    if stats['keep_ratio_percent'] > 50:
        # Possible misconfiguration
        send_alert("Filter keeping >50% of logs")
        

DEPLOYMENT IN YOUR CODEBASE:
────────────────────────────

Option A: In log ingestion module
  
  # insight/api/main.py or wherever logs are ingested
  from scripts.log_filter_soc import SOCLogFilter
  
  @app.route('/ingest-logs', methods=['POST'])
  def ingest_logs():
      raw_logs = request.json.get('logs', [])
      
      filter = SOCLogFilter()
      filtered, contexts = filter.filter_logs(raw_logs)
      
      # Forward only security events
      return {'alerts': len(filtered), 'details': filtered}


Option B: In pipeline processor
  
  # insight/pipeline.py
  from scripts.log_filter_soc import SOCLogFilter
  
  class SecurityLogPipeline:
      def __init__(self):
          self.filter = SOCLogFilter(verbosity=1)
      
      def process(self, logs):
          filtered, contexts = self.filter.filter_logs(logs)
          return self.analyze_security_events(filtered, contexts)


Option C: In data generator for training
  
  # insight/data/generator.py  
  from scripts.log_filter_soc import SOCLogFilter
  
  def generate_security_dataset():
      # Filter raw logs to create training dataset
      soc_filter = SOCLogFilter()
      clean_logs = soc_filter.filter_logs(raw_system_logs)
      return clean_logs  # Only real security events
    """)


if __name__ == "__main__":
    demo_pipeline()
    print("\n" + "="*70)
    integration_example()
    print("="*70 + "\n")

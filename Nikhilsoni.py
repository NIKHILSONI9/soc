#!/usr/bin/env python3
"""
Real-time PII Defense - Project Guardian 2.0
PII Detector and Redactor using Declarative Pattern Configuration
"""
import csv
import json
import re
import sys
from typing import Dict, List, Tuple, Any, Pattern, Callable, Optional


class PIIDetector:
    """
    A PII detection and redaction system using declarative pattern configuration
    for both standalone and combinatorial PII.
    """
    
    def __init__(self):
        # Standalone PII patterns with detection and redaction functions
        self.standalone_patterns = [
            {
                'name': 'phone',
                'pattern': re.compile(r'\b\d{10}\b'),
                'validator': lambda x: len(re.sub(r'\D', '', x)) == 10,
                'redactor': lambda x: re.sub(r'(\d{2})\d{6}(\d{2})', r'\1XXXXXX\2', re.sub(r'\D', '', x))
            },
            {
                'name': 'aadhar',
                'pattern': re.compile(r'\b\d{4}\s*\d{4}\s*\d{4}\b'),
                'validator': lambda x: len(re.sub(r'\D', '', x)) == 12,
                'redactor': lambda x: re.sub(r'(\d{4})\s*\d{4}\s*(\d{4})', r'\1 XXXX XX\2', x)
            },
            {
                'name': 'passport',
                'pattern': re.compile(r'\b[A-Z]\d{7}\b'),
                'validator': lambda x: True,
                'redactor': lambda x: x[:4] + 'XXXX'
            },
            {
                'name': 'upi_id',
                'pattern': re.compile(r'\b[\w.-]+@[\w.-]+\b'),
                'validator': lambda x: '@' in x,
                'redactor': self._redact_upi
            }
        ]
        
        # Combinatorial PII field configurations
        self.combinatorial_fields = {
            'name': {
                'validator': self._is_full_name,
                'redactor': self._redact_name
            },
            'email': {
                'validator': self._is_email,
                'redactor': self._redact_email
            },
            'address': {
                'validator': self._is_physical_address,
                'redactor': lambda x: '[REDACTED_ADDRESS]'
            },
            'device_id': {
                'validator': lambda x: len(x) > 5,
                'redactor': lambda x: '[REDACTED_DEVICE_ID]'
            },
            'ip_address': {
                'validator': lambda x: len(x) > 5,
                'redactor': lambda x: '[REDACTED_IP]'
            }
        }
        
        # Address detection keywords
        self.address_keywords = ['street', 'road', 'avenue', 'lane', 'block', 'sector', 'nagar', 'colony']

    def _is_full_name(self, value: str) -> bool:
        """Check if value contains both first and last name."""
        return bool(re.match(r'^[A-Z][a-z]+\s+[A-Z][a-z]+$', value))

    def _is_email(self, value: str) -> bool:
        """Check if value is a valid email address."""
        return bool(re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value))

    def _is_physical_address(self, value: str) -> bool:
        """Check if value appears to be a physical address."""
        value_lower = value.lower()
        has_keyword = any(kw in value_lower for kw in self.address_keywords)
        has_numbers = bool(re.search(r'\d', value))
        return has_keyword and has_numbers and len(value) > 10

    def _redact_upi(self, value: str) -> str:
        """Redact UPI ID values."""
        if '@' in value:
            username, domain = value.split('@', 1)
            if re.match(r'^\d{10}$', username):
                username = re.sub(r'(\d{2})\d{6}(\d{2})', r'\1XXXXXX\2', username)
            else:
                username = username[:2] + 'XXX' if len(username) > 2 else 'XXX'
            return f'{username}@{domain}'
        return '[REDACTED_UPI]'

    def _redact_name(self, value: str) -> str:
        """Redact name values."""
        parts = value.split()
        return ' '.join(part[0] + 'XXX' for part in parts)

    def _redact_email(self, value: str) -> str:
        """Redact email values."""
        username, domain = value.split('@', 1)
        return f'{username[:2]}XXX@{domain}'

    def detect_standalone_pii(self, data: Dict[str, Any]) -> List[str]:
        """Detect standalone PII using configured patterns."""
        pii_fields = []
        
        for field, value in data.items():
            if not value:
                continue
                
            value_str = str(value)
            for pattern_config in self.standalone_patterns:
                if (pattern_config['pattern'].search(value_str) and 
                    pattern_config['validator'](value_str)):
                    pii_fields.append(field)
                    break
        
        return pii_fields

    def detect_combinatorial_pii(self, data: Dict[str, Any]) -> Tuple[List[str], bool]:
        """Detect combinatorial PII fields and check for combinations."""
        detected_fields = []
        
        for field, config in self.combinatorial_fields.items():
            if field in data and data[field]:
                value_str = str(data[field])
                if config['validator'](value_str):
                    detected_fields.append(field)
        
        has_combination = len(detected_fields) >= 2
        return detected_fields, has_combination

    def redact_value(self, value: Any, field: str) -> str:
        """Redact a value based on its field type and content."""
        if not value:
            return value
            
        value_str = str(value)
        
        # Check standalone patterns first
        for pattern_config in self.standalone_patterns:
            if (pattern_config['pattern'].search(value_str) and 
                pattern_config['validator'](value_str)):
                return pattern_config['redactor'](value_str)
        
        # Check combinatorial patterns
        if field in self.combinatorial_fields:
            config = self.combinatorial_fields[field]
            if config['validator'](value_str):
                return config['redactor'](value_str)
        
        return value_str

    def process_record(self, record_data: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        """Process a record and return redacted data with PII flag."""
        redacted_data = record_data.copy()
        
        # Detect and redact standalone PII
        standalone_pii = self.detect_standalone_pii(record_data)
        for field in standalone_pii:
            redacted_data[field] = self.redact_value(record_data[field], field)
        
        # Detect and redact combinatorial PII
        combinatorial_fields, has_combination = self.detect_combinatorial_pii(record_data)
        if has_combination:
            for field in combinatorial_fields:
                redacted_data[field] = self.redact_value(record_data[field], field)
        
        is_pii = bool(standalone_pii or has_combination)
        return redacted_data, is_pii


def main():
    """Main function to process CSV file."""
    if len(sys.argv) != 2:
        print("Usage: python3 detector.py <input_csv_file>")
        sys.exit(1)
    
    input_file = sys.argv[1]
    output_file = input_file.replace('.csv', '_redacted.csv')
    
    detector = PIIDetector()
    
    try:
        with open(input_file, 'r', encoding='utf-8') as infile:
            csv_reader = csv.DictReader(infile)
            fieldnames = csv_reader.fieldnames
            
            if not fieldnames or 'record_id' not in fieldnames or 'data_json' not in fieldnames:
                print("Error: CSV must contain 'record_id' and 'data_json' columns")
                sys.exit(1)
            
            output_rows = []
            
            for row in csv_reader:
                record_id = row['record_id']
                data_json = row['data_json']
                
                try:
                    data = json.loads(data_json)
                    redacted_data, is_pii = detector.process_record(data)
                    
                    output_rows.append({
                        'record_id': record_id,
                        'redacted_data_json': json.dumps(redacted_data),
                        'is_pii': is_pii
                    })
                    
                except json.JSONDecodeError:
                    output_rows.append({
                        'record_id': record_id,
                        'redacted_data_json': data_json,
                        'is_pii': False
                    })
        
        # Write output
        with open(output_file, 'w', newline='', encoding='utf-8') as outfile:
            writer = csv.DictWriter(outfile, fieldnames=['record_id', 'redacted_data_json', 'is_pii'])
            writer.writeheader()
            writer.writerows(output_rows)
        
        print(f"Processed {len(output_rows)} records. Output: {output_file}")
        
    except Exception as e:
        print(f"Error: {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    main()
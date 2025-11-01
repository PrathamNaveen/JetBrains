#!/usr/bin/env python3
"""
Git Secret Scanner - LLM-powered tool to detect secrets in Git commits
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, asdict
from typing import List, Optional, Dict, Any
from pathlib import Path
import math
from dotenv import load_dotenv

load_dotenv()

# Groq client
try:
    from groq import Groq
except ImportError:
    print("Error: groq package not installed. Run: pip install groq")
    sys.exit(1)


@dataclass
class Finding:
    """Represents a secret or sensitive data finding"""
    commit_hash: str
    file_path: str
    line_number: Optional[int]
    snippet: str
    finding_type: str
    rationale: str
    confidence: str  # high, medium, low
    heuristic_match: bool = False


class SecretHeuristics:
    """Simple heuristics for pre-filtering potential secrets"""
    
    PATTERNS = {
        'api_key': r'(?i)(api[_-]?key|apikey|api[_-]?secret)[\s=:]+["\']?([a-zA-Z0-9_\-]{20,})["\']?',
        'aws_key': r'AKIA[0-9A-Z]{16}',
        'private_key': r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
        'password': r'(?i)(password|passwd|pwd)[\s=:]+["\']([^"\'\s]{8,})["\']',
        'token': r'(?i)(token|auth[_-]?token)[\s=:]+["\']?([a-zA-Z0-9_\-\.]{20,})["\']?',
        'secret': r'(?i)(secret|client[_-]?secret)[\s=:]+["\']?([a-zA-Z0-9_\-]{20,})["\']?',
        'connection_string': r'(?i)(mongodb|mysql|postgres|postgresql)://[^\s]+',
        'jwt': r'eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+',
        'github_token': r'gh[pousr]_[A-Za-z0-9_]{36,}',
        'slack_token': r'xox[baprs]-[0-9a-zA-Z\-]{10,}',
    }
    
    @classmethod
    def scan_text(cls, text: str) -> List[Dict[str, Any]]:
        """Scan text for potential secrets using regex patterns"""
        findings = []
        for finding_type, pattern in cls.PATTERNS.items():
            for match in re.finditer(pattern, text):
                findings.append({
                    'type': finding_type,
                    'match': match.group(0),
                    'start': match.start(),
                    'end': match.end()
                })
        return findings
    
    @classmethod
    def calculate_entropy(cls, text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0.0
        entropy = 0.0
        for x in range(256):
            p_x = text.count(chr(x)) / len(text)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy
    
    @classmethod
    def has_high_entropy(cls, text: str, threshold: float = 4.5) -> bool:
        """Check if text has high entropy (potential random secret)"""
        # Only check strings of reasonable length
        if len(text) < 20 or len(text) > 200:
            return False
        return cls.calculate_entropy(text) > threshold


class GitScanner:
    """Git repository scanner"""
    
    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path).resolve()
        self.temp_dir = None
        
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.temp_dir:
            import shutil
            shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def clone_if_url(self, repo: str) -> Path:
        """Clone repository if URL is provided, otherwise return path"""
        if repo.startswith(('http://', 'https://', 'git@')):
            self.temp_dir = tempfile.mkdtemp(prefix='git_scanner_')
            print(f"Cloning repository to {self.temp_dir}...")
            subprocess.run(
                ['git', 'clone', '--depth', '100', repo, self.temp_dir],
                check=True,
                capture_output=True
            )
            return Path(self.temp_dir)
        return Path(repo)
    
    def get_commits(self, n: int) -> List[str]:
        """Get the last N commit hashes"""
        result = subprocess.run(
            ['git', '-C', str(self.repo_path), 'log', f'-{n}', '--format=%H'],
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout.strip().split('\n')
    
    def get_commit_diff(self, commit_hash: str) -> str:
        """Get the diff for a specific commit"""
        result = subprocess.run(
            ['git', '-C', str(self.repo_path), 'show', commit_hash],
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout
    
    def get_commit_message(self, commit_hash: str) -> str:
        """Get commit message"""
        result = subprocess.run(
            ['git', '-C', str(self.repo_path), 'log', '-1', '--format=%B', commit_hash],
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout.strip()
    
    def parse_diff(self, diff: str) -> List[Dict[str, Any]]:
        """Parse diff into structured format"""
        chunks = []
        current_file = None
        current_chunk = []
        line_number = 0
        
        for line in diff.split('\n'):
            if line.startswith('diff --git'):
                if current_file and current_chunk:
                    chunks.append({
                        'file': current_file,
                        'lines': '\n'.join(current_chunk),
                        'start_line': line_number
                    })
                current_chunk = []
                # Extract filename
                parts = line.split(' b/')
                current_file = parts[-1] if len(parts) > 1 else 'unknown'
                
            elif line.startswith('@@'):
                # Extract line number
                match = re.search(r'\+(\d+)', line)
                if match:
                    line_number = int(match.group(1))
                    
            elif line.startswith('+') and not line.startswith('+++'):
                current_chunk.append(line[1:])  # Remove the + prefix
                
        if current_file and current_chunk:
            chunks.append({
                'file': current_file,
                'lines': '\n'.join(current_chunk),
                'start_line': line_number
            })
            
        return chunks


class LLMAnalyzer:
    """LLM-based secret analyzer using Groq"""
    
    def __init__(self, model: str = "llama-3.3-70b-versatile", api_key: Optional[str] = None):
        self.model = model
        self.client = Groq(api_key=api_key or os.getenv('GROQ_API_KEY'))
        
    def analyze_chunk(self, chunk: str, context: str = "") -> List[Dict[str, Any]]:
        """Analyze a code chunk for secrets using LLM"""
        
        prompt = f"""Analyze the following code diff for secrets, credentials, and sensitive data.

Context: {context}

Code diff:
```
{chunk}
```

Identify any:
- API keys, tokens, or credentials
- Passwords or secrets
- Private keys or certificates
- Database connection strings
- OAuth tokens or secrets
- Hardcoded sensitive configuration

For each finding, respond with a JSON array of objects with these fields:
- finding_type: (e.g., "api_key", "password", "private_key", etc.)
- snippet: The actual sensitive text found (max 100 chars)
- rationale: Brief explanation of why this is sensitive
- confidence: "high", "medium", or "low"

If no secrets found, return an empty array: []

Respond ONLY with valid JSON, no other text."""

        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a security expert analyzing code for secrets and sensitive data. Respond only with valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.1,
                max_tokens=1000
            )
            
            content = response.choices[0].message.content.strip()
            # Extract JSON if wrapped in markdown code blocks
            if content.startswith('```'):
                content = re.sub(r'^```(?:json)?\n', '', content)
                content = re.sub(r'\n```$', '', content)
            
            findings = json.loads(content)
            return findings if isinstance(findings, list) else []
            
        except Exception as e:
            print(f"Warning: LLM analysis failed: {e}", file=sys.stderr)
            return []


def scan_repository(repo: str, n_commits: int, output_file: str, llm_model: str = "llama-3.3-70b-versatile"):
    """Main scanning function"""
    
    findings: List[Finding] = []
    
    with GitScanner(repo) as scanner:
        # Clone if URL
        repo_path = scanner.clone_if_url(repo)
        scanner.repo_path = repo_path
        
        # Get commits
        print(f"Scanning last {n_commits} commits...")
        commits = scanner.get_commits(n_commits)
        
        # Initialize LLM analyzer
        analyzer = LLMAnalyzer(model=llm_model)
        
        # Scan each commit
        for i, commit_hash in enumerate(commits, 1):
            print(f"[{i}/{len(commits)}] Analyzing commit {commit_hash[:8]}...")
            
            # Get commit data
            diff = scanner.get_commit_diff(commit_hash)
            message = scanner.get_commit_message(commit_hash)
            
            # Check commit message for secrets
            heuristic_findings = SecretHeuristics.scan_text(message)
            if heuristic_findings:
                for hf in heuristic_findings:
                    findings.append(Finding(
                        commit_hash=commit_hash,
                        file_path="commit_message",
                        line_number=None,
                        snippet=hf['match'][:100],
                        finding_type=hf['type'],
                        rationale="Secret pattern detected in commit message",
                        confidence="high",
                        heuristic_match=True
                    ))
            
            # Parse diff into chunks
            chunks = scanner.parse_diff(diff)
            
            for chunk in chunks:
                # Pre-filter with heuristics
                heuristic_findings = SecretHeuristics.scan_text(chunk['lines'])
                
                # Check for high entropy strings
                for line in chunk['lines'].split('\n'):
                    words = re.findall(r'[a-zA-Z0-9+/=_\-]{20,}', line)
                    for word in words:
                        if SecretHeuristics.has_high_entropy(word):
                            heuristic_findings.append({
                                'type': 'high_entropy_string',
                                'match': word,
                                'start': 0,
                                'end': len(word)
                            })
                
                # If heuristics found something, use LLM for verification
                if heuristic_findings:
                    llm_findings = analyzer.analyze_chunk(
                        chunk['lines'][:2000],  # Limit chunk size
                        context=f"Commit: {commit_hash[:8]}, File: {chunk['file']}"
                    )
                    
                    for lf in llm_findings:
                        findings.append(Finding(
                            commit_hash=commit_hash,
                            file_path=chunk['file'],
                            line_number=chunk['start_line'],
                            snippet=lf.get('snippet', '')[:100],
                            finding_type=lf.get('finding_type', 'unknown'),
                            rationale=lf.get('rationale', ''),
                            confidence=lf.get('confidence', 'medium'),
                            heuristic_match=True
                        ))
                elif len(chunk['lines']) > 50:  # For larger chunks without heuristic hits, spot check with LLM
                    # Random sampling to reduce API calls
                    if i % 3 == 0:  # Check every 3rd commit
                        llm_findings = analyzer.analyze_chunk(
                            chunk['lines'][:1000],
                            context=f"Commit: {commit_hash[:8]}, File: {chunk['file']}"
                        )
                        for lf in llm_findings:
                            findings.append(Finding(
                                commit_hash=commit_hash,
                                file_path=chunk['file'],
                                line_number=chunk['start_line'],
                                snippet=lf.get('snippet', '')[:100],
                                finding_type=lf.get('finding_type', 'unknown'),
                                rationale=lf.get('rationale', ''),
                                confidence=lf.get('confidence', 'low'),
                                heuristic_match=False
                            ))
    
    # Write report
    report = {
        'scan_summary': {
            'repository': repo,
            'commits_scanned': n_commits,
            'total_findings': len(findings),
            'high_confidence': len([f for f in findings if f.confidence == 'high']),
            'medium_confidence': len([f for f in findings if f.confidence == 'medium']),
            'low_confidence': len([f for f in findings if f.confidence == 'low'])
        },
        'findings': [asdict(f) for f in findings]
    }
    
    with open(output_file, 'w') as f:
        json.dump(report, f, indent=2)
    
    print(f"\n✓ Scan complete! Found {len(findings)} potential secrets.")
    print(f"  High confidence: {report['scan_summary']['high_confidence']}")
    print(f"  Medium confidence: {report['scan_summary']['medium_confidence']}")
    print(f"  Low confidence: {report['scan_summary']['low_confidence']}")
    print(f"\nReport saved to: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description='Scan Git repository for secrets using LLM analysis',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --repo /path/to/repo --n 10 --out report.json
  %(prog)s --repo https://github.com/user/repo.git --n 20 --out scan.json
  %(prog)s --repo . --n 5 --out findings.json --model llama-3.1-70b-versatile
        """
    )
    
    parser.add_argument(
        '--repo',
        required=True,
        help='Path to local Git repository or URL to clone'
    )
    
    parser.add_argument(
        '--n',
        type=int,
        default=10,
        help='Number of recent commits to scan (default: 10)'
    )
    
    parser.add_argument(
        '--out',
        default='report.json',
        help='Output JSON report file (default: report.json)'
    )
    
    parser.add_argument(
        '--model',
        default='llama-3.3-70b-versatile',
        help='Groq model to use (default: llama-3.3-70b-versatile)'
    )
    
    args = parser.parse_args()
    
    # Check for API key
    if not os.getenv('GROQ_API_KEY'):
        print("Error: GROQ_API_KEY environment variable not set", file=sys.stderr)
        print("Set it with: export GROQ_API_KEY='your-api-key'", file=sys.stderr)
        print("Get your free API key at: https://console.groq.com/keys", file=sys.stderr)
        sys.exit(1)
    
    try:
        scan_repository(args.repo, args.n, args.out, args.model)
    except subprocess.CalledProcessError as e:
        print(f"Error: Git command failed: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
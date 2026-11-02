#!/usr/bin/env python3
'''
Compare JAWS fingerprint values produced by ja3_fingerprint.so and
jax_fingerprint.so from their respective log files.

Exit 0 if the values match, 1 otherwise.
'''
#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements.  See the NOTICE file
#  distributed with this work for additional information
#  regarding copyright ownership.  The ASF licenses this file
#  to you under the Apache License, Version 2.0 (the
#  "License"); you may not use this file except in compliance
#  with the License.  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

import re
import sys


def extract_jaws_value(filepath):
    '''Extract the first JAWS fingerprint value from a log file.

    Both ja3_fingerprint.log and jax_fingerprint.log contain a field of the
    form "JAWS: <value>" in their tab-separated log entries.
    '''
    with open(filepath) as f:
        content = f.read()
    match = re.search(r'JAWS:\s*(\S+)', content)
    if not match:
        print(f'ERROR: JAWS value not found in {filepath}', file=sys.stderr)
        return None
    return match.group(1)


def main():
    if len(sys.argv) != 3:
        print(f'Usage: {sys.argv[0]} <ja3_fingerprint.log> <jax_fingerprint.log>', file=sys.stderr)
        return 1

    ja3_jaws = extract_jaws_value(sys.argv[1])
    jax_jaws = extract_jaws_value(sys.argv[2])

    if ja3_jaws is None or jax_jaws is None:
        return 1

    print(f'ja3_fingerprint JAWS: {ja3_jaws}')
    print(f'jax_fingerprint JAWS: {jax_jaws}')

    if ja3_jaws != jax_jaws:
        print(f'FAIL: values differ: {ja3_jaws} != {jax_jaws}', file=sys.stderr)
        return 1

    print('PASS: JAWS fingerprints match')
    return 0


if __name__ == '__main__':
    sys.exit(main())

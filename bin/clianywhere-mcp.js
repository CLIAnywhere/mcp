#!/usr/bin/env node
// Executable entry point. All logic lives in dist/index.js, which has no
// side effects on import (so tests and other tools can import it).
import { run } from '../dist/index.js';

run();

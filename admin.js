import {createVault} from './vault.js';
process.umask(0o077);
const vault=createVault('safevault.db');
try {
  if(!vault.promote(process.argv[2]))throw new Error('Register a valid user first.');
  console.log('Admin role assigned locally. Sign in again.');
} finally {vault.close();}

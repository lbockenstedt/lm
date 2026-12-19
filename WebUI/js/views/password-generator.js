// Bridge the shared generator to the classic Credential Vault add/edit dialog.
import { mountPasswordGenerator } from '../core/password-generator.js';

lmViews.passwordGenerator = mountPasswordGenerator;

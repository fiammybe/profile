# Security Recommendations for Profile Module

## Implemented Fixes

The following critical security vulnerabilities have been addressed in this update:

### 1. SQL Injection Prevention ✓
- **Files**: admin/finduser.php, edituser.php, search.php
- **Changes**:
  - All user inputs are now sanitized with `icms_core_DataFilter::addSlashes()`
  - Raw SQL queries replaced with ORM methods
  - Sortby parameter validated against whitelist and regex patterns
  - UID arrays sanitized with `array_map('intval', ...)`

### 2. XSS Prevention ✓
- **Files**: activate.php
- **Changes**:
  - Username output wrapped with `htmlspecialchars($value, ENT_QUOTES, 'UTF-8')`
  - Prevents execution of malicious JavaScript

### 3. Path Traversal Protection ✓
- **Files**: edituser.php (3 locations)
- **Changes**:
  - Added `basename()` to strip directory components
  - Enhanced `realpath()` validation checks
  - Ensures files can only be accessed within upload directory

### 4. Cryptographic Improvements ✓
- **Files**: register.php, changemail.php
- **Changes**:
  - Activation keys upgraded from 8-char to 32-char using `random_bytes(16)`
  - Email change keys upgraded from MD5 to HMAC-SHA256
  - Significantly increases security against brute-force attacks

### 5. CSRF Protection ✓
- **Files**: changemail.php
- **Changes**:
  - Added `icms::$security->check()` for email change initiation
  - Prevents cross-site request forgery attacks

### 6. Session Security ✓
- **Files**: activate.php, register.php
- **Changes**:
  - Added `session_regenerate_id(true)` after privilege escalation
  - Prevents session fixation attacks

### 7. Input Validation ✓
- **Files**: register.php
- **Changes**:
  - Type-specific validation for all dynamic fields
  - Email, URL, date, and integer validation
  - Proper sanitization for text fields

### 8. Privacy Protection ✓
- **Files**: changemail.php
- **Changes**:
  - IP addresses hashed with SHA-256 instead of plain text
  - Email parameters properly URL-encoded

---

## Remaining Recommendations

### High Priority

#### 1. Implement Rate Limiting
**Status**: Not Implemented  
**Priority**: HIGH  
**Affected Files**: register.php, activate.php, changepass.php, changemail.php

**Recommendation**:
```php
// Example implementation using session-based rate limiting
function checkRateLimit($action, $user_id, $max_attempts, $window_seconds) {
    $key = "rate_limit_{$action}_{$user_id}";
    
    if (!isset($_SESSION[$key])) {
        $_SESSION[$key] = array('count' => 0, 'start' => time());
    }
    
    $data = $_SESSION[$key];
    
    // Reset counter if window expired
    if (time() - $data['start'] > $window_seconds) {
        $_SESSION[$key] = array('count' => 1, 'start' => time());
        return true;
    }
    
    // Check if limit exceeded
    if ($data['count'] >= $max_attempts) {
        return false;
    }
    
    // Increment counter
    $_SESSION[$key]['count']++;
    return true;
}

// Usage in changepass.php:
if (!checkRateLimit('password_change', icms::$user->getVar('uid'), 5, 3600)) {
    redirect_header(PROFILE_URL.'changepass.php', 3, _MD_PROFILE_RATE_LIMIT_EXCEEDED);
}
```

#### 2. Add Security Headers
**Status**: Not Implemented  
**Priority**: HIGH  
**Affected Files**: header.php or main configuration

**Recommendation**:
```php
// Add to header.php or main configuration file
header("X-Frame-Options: SAMEORIGIN");
header("X-Content-Type-Options: nosniff");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'self';");

// For HTTPS sites only:
if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
    header("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload");
}
```

#### 3. Improve Password Validation
**Status**: Partially Implemented  
**Priority**: HIGH  
**Affected Files**: changepass.php, register.php

**Recommendation**:
```php
// Add password strength validation function
function validatePasswordStrength($password, $username, $email) {
    $errors = array();
    
    // Minimum length
    if (strlen($password) < 10) {
        $errors[] = _MD_PROFILE_PASSWORD_TOO_SHORT;
    }
    
    // Complexity requirements
    if (!preg_match('/[A-Z]/', $password)) {
        $errors[] = _MD_PROFILE_PASSWORD_NO_UPPERCASE;
    }
    if (!preg_match('/[a-z]/', $password)) {
        $errors[] = _MD_PROFILE_PASSWORD_NO_LOWERCASE;
    }
    if (!preg_match('/[0-9]/', $password)) {
        $errors[] = _MD_PROFILE_PASSWORD_NO_NUMBER;
    }
    if (!preg_match('/[^A-Za-z0-9]/', $password)) {
        $errors[] = _MD_PROFILE_PASSWORD_NO_SPECIAL;
    }
    
    // Check against username and email
    if (stripos($password, $username) !== false) {
        $errors[] = _MD_PROFILE_PASSWORD_CONTAINS_USERNAME;
    }
    if (stripos($password, $email) !== false) {
        $errors[] = _MD_PROFILE_PASSWORD_CONTAINS_EMAIL;
    }
    
    // Check against common passwords list
    $commonPasswords = array('password', '123456', 'qwerty', 'admin', 'letmein');
    if (in_array(strtolower($password), $commonPasswords)) {
        $errors[] = _MD_PROFILE_PASSWORD_TOO_COMMON;
    }
    
    return $errors;
}
```

### Medium Priority

#### 4. Implement Audit Logging
**Status**: Not Implemented  
**Priority**: MEDIUM  
**Affected Files**: All files handling sensitive operations

**Recommendation**:
```php
// Create audit log function
function logSecurityEvent($event_type, $user_id, $details, $severity = 'INFO') {
    $log_entry = array(
        'timestamp' => date('Y-m-d H:i:s'),
        'event_type' => $event_type,
        'user_id' => $user_id,
        'ip_address' => hash('sha256', $_SERVER['REMOTE_ADDR']),
        'user_agent' => substr($_SERVER['HTTP_USER_AGENT'], 0, 255),
        'severity' => $severity,
        'details' => $details
    );
    
    // Log to database
    $handler = icms_getModuleHandler('audit_log', 'profile');
    if ($handler) {
        $handler->insertLog($log_entry);
    }
    
    // Also log to file for critical events
    if ($severity === 'CRITICAL' || $severity === 'HIGH') {
        error_log(json_encode($log_entry), 3, ICMS_ROOT_PATH.'/logs/security_audit.log');
    }
}

// Usage examples:
logSecurityEvent('password_change_success', icms::$user->getVar('uid'), 'Password changed', 'INFO');
logSecurityEvent('failed_login', 0, 'Invalid password for user: '.$username, 'WARNING');
logSecurityEvent('email_change_init', icms::$user->getVar('uid'), 'Email change to: '.$newemail, 'INFO');
logSecurityEvent('account_activation', $uid, 'Account activated', 'INFO');
```

#### 5. Add File Upload Magic Byte Validation
**Status**: Not Implemented  
**Priority**: MEDIUM  
**Affected Files**: edituser.php

**Recommendation**:
```php
// After successful upload, verify file is actually an image
if ($uploader->upload()) {
    $file_path = $uploader->getSavedDestination();
    
    // Verify with getimagesize (checks magic bytes)
    $image_info = @getimagesize($file_path);
    if ($image_info === false) {
        unlink($file_path);
        redirect_header('edituser.php', 3, _MD_PROFILE_INVALID_IMAGE_FILE);
    }
    
    // Additional check: verify MIME type matches extension
    $allowed_types = array(
        IMAGETYPE_GIF => 'image/gif',
        IMAGETYPE_JPEG => 'image/jpeg',
        IMAGETYPE_PNG => 'image/png'
    );
    
    if (!isset($allowed_types[$image_info[2]])) {
        unlink($file_path);
        redirect_header('edituser.php', 3, _MD_PROFILE_INVALID_IMAGE_TYPE);
    }
    
    // Re-encode image to strip any embedded code
    switch ($image_info[2]) {
        case IMAGETYPE_GIF:
            $img = imagecreatefromgif($file_path);
            imagegif($img, $file_path);
            break;
        case IMAGETYPE_JPEG:
            $img = imagecreatefromjpeg($file_path);
            imagejpeg($img, $file_path, 90);
            break;
        case IMAGETYPE_PNG:
            $img = imagecreatefrompng($file_path);
            imagepng($img, $file_path);
            break;
    }
    imagedestroy($img);
    
    // Continue with normal processing...
}
```

#### 6. Improve Error Handling
**Status**: Partially Implemented  
**Priority**: MEDIUM  
**Affected Files**: All files

**Recommendation**:
```php
// Generic error display for users
function displayGenericError() {
    return _MD_PROFILE_GENERIC_ERROR;
}

// Detailed error logging for administrators
function logDetailedError($error, $context = array()) {
    if (icms::$user && icms::$user->isAdmin()) {
        // Show detailed error to admins
        return $error;
    } else {
        // Log detailed error
        error_log('Profile Module Error: ' . $error . ' | Context: ' . json_encode($context));
        // Return generic message to users
        return displayGenericError();
    }
}

// Usage example in edituser.php:
if (!$member_handler->insertUser($edituser)) {
    include ICMS_ROOT_PATH.'/header.php';
    echo logDetailedError($edituser->getHtmlErrors(), array('uid' => $edituser->getVar('uid')));
}
```

### Low Priority

#### 7. Implement CAPTCHA on Registration
**Status**: Partially Implemented  
**Priority**: LOW  
**Note**: System has CAPTCHA support but should be mandatory

**Recommendation**:
- Make CAPTCHA mandatory (not optional) for registration
- Consider using modern CAPTCHA (reCAPTCHA v3, hCaptcha)
- Add CAPTCHA to password reset and email change

#### 8. Add Autocomplete Off for Sensitive Fields
**Status**: Not Implemented  
**Priority**: LOW  
**Affected Files**: changepass.php, register.php

**Recommendation**:
```php
// Modify password field creation
$pwd_element = new icms_form_elements_Password('', 'password', 10, 32, '', false, 
    ($icmsConfigUser['pass_level'] ? 'password_adv' : ''));
$pwd_element->setExtra('autocomplete="new-password"');
```

#### 9. Implement Subresource Integrity (SRI)
**Status**: Not Implemented  
**Priority**: LOW  
**Affected Files**: Templates

**Recommendation**:
```html
<!-- Add SRI hashes for external JavaScript and CSS -->
<script src="https://code.jquery.com/jquery-3.6.0.min.js" 
    integrity="sha384-..." 
    crossorigin="anonymous"></script>
```

---

## Configuration Recommendations

### PHP Configuration (php.ini)
```ini
# Security hardening
expose_php = Off
display_errors = Off
log_errors = On
error_log = /var/log/php_errors.log

# Session security
session.cookie_httponly = 1
session.cookie_secure = 1  # For HTTPS only
session.use_strict_mode = 1
session.cookie_samesite = Strict
session.gc_maxlifetime = 3600
session.use_only_cookies = 1

# File upload limits
upload_max_filesize = 2M
post_max_size = 8M
max_file_uploads = 3

# Disable dangerous functions
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source
```

### Web Server Configuration (Apache .htaccess)
```apache
# Security headers
Header always set X-Frame-Options "SAMEORIGIN"
Header always set X-Content-Type-Options "nosniff"
Header always set X-XSS-Protection "1; mode=block"
Header always set Referrer-Policy "strict-origin-when-cross-origin"

# Prevent directory listing
Options -Indexes

# Protect sensitive files
<FilesMatch "^\.">
    Order allow,deny
    Deny from all
</FilesMatch>

# Protect configuration files
<FilesMatch "\.(ini|log|conf|sql|bak)$">
    Order allow,deny
    Deny from all
</FilesMatch>

# Enable HTTPS redirect (if using SSL)
# RewriteEngine On
# RewriteCond %{HTTPS} off
# RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
```

### Database Security
```sql
-- Create separate database user with minimal privileges
CREATE USER 'profile_user'@'localhost' IDENTIFIED BY 'strong_password';
GRANT SELECT, INSERT, UPDATE, DELETE ON impresscms.profile_* TO 'profile_user'@'localhost';
GRANT SELECT ON impresscms.users TO 'profile_user'@'localhost';
FLUSH PRIVILEGES;
```

---

## Testing Recommendations

### Security Testing Tools
1. **OWASP ZAP**: Automated security scanner
2. **Burp Suite**: Manual penetration testing
3. **SQLMap**: SQL injection testing
4. **XSSer**: XSS vulnerability scanner
5. **PHPStan/Psalm**: Static analysis with security rules

### Manual Testing Checklist
- [ ] Test all input fields with SQL injection payloads
- [ ] Test XSS vectors in all user-generated content
- [ ] Verify CSRF tokens on all state-changing operations
- [ ] Test file upload with malicious files
- [ ] Verify path traversal protection
- [ ] Test rate limiting on sensitive endpoints
- [ ] Verify session security (fixation, hijacking)
- [ ] Test authentication bypass attempts
- [ ] Verify authorization checks
- [ ] Test error handling (information disclosure)

---

## Monitoring and Response

### Security Monitoring
1. Set up log monitoring for:
   - Failed login attempts (> 5 in 10 minutes)
   - Rapid registration attempts
   - SQL error messages
   - File upload failures
   - Password change attempts

2. Alert on suspicious patterns:
   - Multiple failed logins from same IP
   - Account enumeration attempts
   - Unusual file upload activity
   - Access to non-existent pages (scanning)

### Incident Response Plan
1. **Detection**: Monitor security logs
2. **Analysis**: Investigate suspicious activity
3. **Containment**: Block malicious IPs, disable compromised accounts
4. **Eradication**: Remove malicious code, patch vulnerabilities
5. **Recovery**: Restore from clean backup
6. **Lessons Learned**: Document and improve security

---

## Compliance Notes

### GDPR Compliance
- ✓ User data can be deleted (self-delete feature)
- ✓ Email change with verification
- ✓ Privacy-respecting (IP hashing)
- ⚠ Consider: Data export feature
- ⚠ Consider: Consent management
- ⚠ Consider: Data retention policies

### OWASP ASVS Level 2 Compliance
- ✓ Authentication (V2)
- ✓ Session Management (V3)
- ✓ Access Control (V4)
- ✓ Input Validation (V5)
- ⚠ Cryptography (V6) - Needs password hashing review
- ⚠ Error Handling (V7) - Partially implemented
- ⚠ Data Protection (V8) - Needs encryption at rest
- ✓ Communications (V9) - HTTPS recommended
- ⚠ Malicious Code (V10) - Needs dependency scanning
- ⚠ Business Logic (V11) - Needs review
- ✓ Files (V12) - Basic protection implemented
- ⚠ API (V13) - Not applicable
- ✓ Configuration (V14) - Documented

---

## Maintenance Schedule

### Regular Security Tasks
- **Weekly**: Review security logs
- **Monthly**: Update dependencies
- **Quarterly**: Security code review
- **Annually**: Professional penetration test

### Update Procedures
1. Test updates in development environment
2. Review changelog for security fixes
3. Backup database before update
4. Apply security patches promptly
5. Verify functionality after update

---

## Contact and Support

For security issues:
- Email: security@impresscms.org
- Do not disclose publicly until patched
- Allow reasonable time for response

---

**Last Updated**: 2025-12-22  
**Version**: 1.0  
**Maintainer**: Security Team

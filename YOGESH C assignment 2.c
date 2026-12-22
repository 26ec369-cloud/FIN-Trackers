/* ============================================================
   Project 17: Password Security and User Authentication System
   Single-file C program (only stdio.h and string.h used)
   ============================================================ */

#include <stdio.h>
#include <string.h>

#define MAX_USERS     50
#define MAX_ATTEMPTS  200

/* ---------- Union and structures ---------- */

union Backup {                 /* only one member is used per user */
    char otp[5];               /* 4-digit code */
    char answer[30];           /* security-question answer */
};

struct User {
    char username[20];
    int  passHash;             /* hashed password, never plain text */
    int  backupType;           /* 1 = OTP, 2 = security question */
    union Backup backup;
};

struct AccountStatus {
    int failedCount;           /* wrong passwords in a row */
    int locked;                /* 0 = open, 1 = locked */
};

struct LoginAttempt {
    char username[20];
    int  success;              /* 1 = success, 0 = failed */
};

/* ---------- Shared security settings (extern) ---------- */

int maxAttempts       = 3;
int minPasswordLength = 6;

/* ---------- Function prototypes ---------- */

/* Module 1: registration */
int registerUser(struct User *users, struct AccountStatus *status, int userCount);
int checkPasswordStrength(char *password, char *username);
int hashPassword(char *username, char *password);

/* Module 2: login */
void validateLogin(struct User *users, struct AccountStatus *status, int userCount,
                   struct LoginAttempt *attempts, int *attemptCount);

/* Module 3: account security */
void lockAccount(struct AccountStatus *s);
void unlockAccount(struct User *users, struct AccountStatus *status, int userCount);

/* Module 4: files and reports */
void saveData(struct User *users, struct AccountStatus *status, int userCount,
              struct LoginAttempt *attempts, int attemptCount);
int  loadData(struct User *users, struct AccountStatus *status,
              struct LoginAttempt *attempts, int *attemptCount);
void showReport(struct User *users, struct AccountStatus *status, int userCount,
                struct LoginAttempt *attempts, int attemptCount);

/* ---------- Main menu ---------- */

int main()
{
    struct User          users[MAX_USERS];
    struct AccountStatus status[MAX_USERS];
    struct LoginAttempt  attempts[MAX_ATTEMPTS];
    int  userCount, attemptCount = 0, choice;
    char pass[30];

    userCount = loadData(users, status, attempts, &attemptCount);

    do {
        printf("\n1. Register\n2. Login\n3. Check password strength\n");
        printf("4. Unlock account\n5. Activity report\n6. Exit\nChoice: ");
        scanf("%d", &choice);

        switch (choice) {
            case 1: userCount = registerUser(users, status, userCount); break;
            case 2: validateLogin(users, status, userCount, attempts, &attemptCount); break;
            case 3: printf("Password: ");
                    scanf("%s", pass);
                    checkPasswordStrength(pass, "");
                    break;
            case 4: unlockAccount(users, status, userCount); break;
            case 5: showReport(users, status, userCount, attempts, attemptCount); break;
            case 6: saveData(users, status, userCount, attempts, attemptCount); break;
            default: printf("Invalid choice\n");
        }
    } while (choice != 6);

    return 0;
}

/* ============================================================
   MODULE 1: REGISTRATION
   ============================================================ */

int hashPassword(char *username, char *password)
{
    int hash = 5381;
    int i;

    for (i = 0; username[i] != '\0'; i++)
        hash = (hash * 33 + username[i]) % 1000003;

    for (i = 0; password[i] != '\0'; i++)
        hash = (hash * 33 + password[i]) % 1000003;

    return hash;
}

int checkPasswordStrength(char *password, char *username)
{
    extern int minPasswordLength;
    int i, len, score = 0;
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSymbol = 0;
    char c;

    len = strlen(password);

    for (i = 0; i < len; i++) {
        c = password[i];
        if (c >= 'A' && c <= 'Z')      hasUpper = 1;
        else if (c >= 'a' && c <= 'z') hasLower = 1;
        else if (c >= '0' && c <= '9') hasDigit = 1;
        else                           hasSymbol = 1;
    }

    if (len >= minPasswordLength) score++;
    if (hasUpper)  score++;
    if (hasLower)  score++;
    if (hasDigit)  score++;
    if (hasSymbol) score++;

    if (username[0] != '\0' && strcmp(password, username) == 0)
        score = 0;

    printf("Strength: [");
    for (i = 0; i < 5; i++) {
        if (i < score) printf("#");
        else           printf("-");
    }
    printf("] ");

    if (score <= 2)      printf("Weak\n");
    else if (score <= 4) printf("Medium\n");
    else                 printf("Strong\n");

    if (len < minPasswordLength) printf("Tip: use at least %d characters.\n", minPasswordLength);
    if (!hasUpper)  printf("Tip: add an uppercase letter.\n");
    if (!hasLower)  printf("Tip: add a lowercase letter.\n");
    if (!hasDigit)  printf("Tip: add a number.\n");
    if (!hasSymbol) printf("Tip: add a symbol like @ or #.\n");
    if (score == 0 && len > 0) printf("Tip: do not use your username as the password.\n");

    return score;
}

int registerUser(struct User *users, struct AccountStatus *status, int userCount)
{
    char name[20], pass[30];
    int i, score, type;

    if (userCount >= MAX_USERS) {
        printf("User limit reached.\n");
        return userCount;
    }

    printf("Username: ");
    scanf("%s", name);

    for (i = 0; i < userCount; i++) {
        if (strcmp(users[i].username, name) == 0) {
            printf("Username already taken.\n");
            return userCount;
        }
    }

    printf("Password: ");
    scanf("%s", pass);

    score = checkPasswordStrength(pass, name);
    if (score < 3) {
        printf("Password too weak. Registration cancelled, please try again.\n");
        return userCount;
    }

    strcpy(users[userCount].username, name);
    users[userCount].passHash = hashPassword(name, pass);

    printf("Backup method (1 = OTP code, 2 = security question): ");
    scanf("%d", &type);
    if (type != 1) type = 2;
    users[userCount].backupType = type;

    if (type == 1) {
        printf("Choose a 4-digit OTP code: ");
        scanf("%s", users[userCount].backup.otp);
    } else {
        printf("Security question: What is your pet's name?\nAnswer: ");
        scanf("%s", users[userCount].backup.answer);
    }

    status[userCount].failedCount = 0;
    status[userCount].locked = 0;

    printf("User registered successfully.\n");
    return userCount + 1;
}

/* ============================================================
   MODULE 2: LOGIN
   ============================================================ */

void validateLogin(struct User *users, struct AccountStatus *status, int userCount,
                   struct LoginAttempt *attempts, int *attemptCount)
{
    extern int maxAttempts;
    static int totalFailed = 0;
    register int i;
    auto int hash;
    int found = -1, ok = 0, left;
    char name[20], pass[30];

    printf("Username: ");
    scanf("%s", name);

    for (i = 0; i < userCount; i++) {
        if (strcmp(users[i].username, name) == 0) {
            found = i;
            break;
        }
    }

    if (found == -1) {
        printf("User not found.\n");
        return;
    }

    if (status[found].locked == 1) {
        printf("This account is locked. Use option 4 to unlock it.\n");
        return;
    }

    printf("Password: ");
    scanf("%s", pass);

    hash = hashPassword(name, pass);
    if (hash == users[found].passHash)
        ok = 1;

    if (*attemptCount < MAX_ATTEMPTS) {
        strcpy(attempts[*attemptCount].username, name);
        attempts[*attemptCount].success = ok;
        (*attemptCount)++;
    }

    if (ok == 1) {
        status[found].failedCount = 0;
        printf("Login successful. Welcome, %s!\n", name);
    } else {
        totalFailed++;
        status[found].failedCount++;
        left = maxAttempts - status[found].failedCount;

        printf("Wrong password. (Failed logins this session: %d)\n", totalFailed);

        if (left <= 0)
            lockAccount(&status[found]);
        else if (left == 1)
            printf("Warning: last attempt before the account locks!\n");
        else
            printf("%d attempts left.\n", left);
    }
}

/* ============================================================
   MODULE 3: ACCOUNT SECURITY (LOCK AND UNLOCK)
   ============================================================ */

void lockAccount(struct AccountStatus *s)
{
    s->locked = 1;
    printf("Too many failed attempts. Account is now LOCKED.\n");
}

void unlockAccount(struct User *users, struct AccountStatus *status, int userCount)
{
    register int i;
    int found = -1, correct = 0;
    char name[20], entered[30];

    printf("Username: ");
    scanf("%s", name);

    for (i = 0; i < userCount; i++) {
        if (strcmp(users[i].username, name) == 0) {
            found = i;
            break;
        }
    }

    if (found == -1) {
        printf("User not found.\n");
        return;
    }

    if (status[found].locked == 0) {
        printf("This account is not locked.\n");
        return;
    }

    if (users[found].backupType == 1) {
        printf("Enter your 4-digit OTP code: ");
        scanf("%s", entered);
        if (strcmp(entered, users[found].backup.otp) == 0)
            correct = 1;
    } else {
        printf("Security question: What is your pet's name?\nAnswer: ");
        scanf("%s", entered);
        if (strcmp(entered, users[found].backup.answer) == 0)
            correct = 1;
    }

    if (correct == 1) {
        status[found].locked = 0;
        status[found].failedCount = 0;
        printf("Account unlocked. You can log in now.\n");
    } else {
        printf("Wrong backup answer. The account stays locked.\n");
    }
}

/* ============================================================
   MODULE 4: FILE STORAGE AND LOGIN ACTIVITY REPORT
   ============================================================ */

void saveData(struct User *users, struct AccountStatus *status, int userCount,
              struct LoginAttempt *attempts, int attemptCount)
{
    FILE *fp;

    fp = fopen("users.dat", "wb");
    if (fp == NULL) {
        printf("Could not save users.\n");
        return;
    }
    fwrite(&userCount, sizeof(int), 1, fp);
    fwrite(users, sizeof(struct User), userCount, fp);
    fwrite(status, sizeof(struct AccountStatus), userCount, fp);
    fclose(fp);

    fp = fopen("attempts.dat", "wb");
    if (fp == NULL) {
        printf("Could not save login attempts.\n");
        return;
    }
    fwrite(&attemptCount, sizeof(int), 1, fp);
    fwrite(attempts, sizeof(struct LoginAttempt), attemptCount, fp);
    fclose(fp);

    printf("Data saved.\n");
}

int loadData(struct User *users, struct AccountStatus *status,
             struct LoginAttempt *attempts, int *attemptCount)
{
    FILE *fp;
    int userCount = 0;

    *attemptCount = 0;

    fp = fopen("users.dat", "rb");
    if (fp != NULL) {
        fread(&userCount, sizeof(int), 1, fp);
        if (userCount < 0 || userCount > MAX_USERS)
            userCount = 0;
        fread(users, sizeof(struct User), userCount, fp);
        fread(status, sizeof(struct AccountStatus), userCount, fp);
        fclose(fp);
    }

    fp = fopen("attempts.dat", "rb");
    if (fp != NULL) {
        fread(attemptCount, sizeof(int), 1, fp);
        if (*attemptCount < 0 || *attemptCount > MAX_ATTEMPTS)
            *attemptCount = 0;
        fread(attempts, sizeof(struct LoginAttempt), *attemptCount, fp);
        fclose(fp);
    }

    return userCount;
}

void showReport(struct User *users, struct AccountStatus *status, int userCount,
                struct LoginAttempt *attempts, int attemptCount)
{
    register int i;
    int okCount = 0, failCount = 0;

    printf("\n===== LOGIN ACTIVITY REPORT =====\n");

    if (attemptCount == 0)
        printf("No login attempts yet.\n");

    for (i = 0; i < attemptCount; i++) {
        printf("%d. %-15s ", i + 1, attempts[i].username);
        if (attempts[i].success == 1) {
            printf("SUCCESS\n");
            okCount++;
        } else {
            printf("FAILED\n");
            failCount++;
        }
    }

    printf("\n----- Accounts -----\n");
    for (i = 0; i < userCount; i++) {
        printf("%-15s failed in a row: %d   ", users[i].username, status[i].failedCount);
        if (status[i].locked == 1)
            printf("LOCKED\n");
        else
            printf("Active\n");
    }

    printf("\nTotal attempts: %d  (Success: %d, Failed: %d)\n",
           attemptCount, okCount, failCount);
}

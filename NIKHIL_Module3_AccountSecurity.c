/* ============================================================
   module3.c : MODULE 3: ACCOUNT SECURITY (LOCK AND UNLOCK)
   ============================================================ */

#include "common.h"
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

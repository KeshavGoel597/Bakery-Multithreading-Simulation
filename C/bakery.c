#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <semaphore.h>
#include <unistd.h>
#include <string.h>
#include <time.h>
// ############## LLM Generated Code Begins ##############
#define MAX_CUSTOMERS 100
#define MAX_SOFA 4
#define MAX_CHEFS 4
#define MAX_OVENS 4
#define MAX_BAKERY 25
#define MAX_EVENTS 5000

// Customer structure
typedef struct {
    int id;
    int arrival_time;
    int enter_time;
    int sit_time;
    int request_time;
    int bake_start_time;
    int pay_time;
    int payment_accepted_time;
    int leave_time;
    int assigned_chef;
    pthread_t thread;
} Customer;

// Event logging structure
typedef struct {
    int timestamp;
    char type[20];  // "Customer" or "Chef"
    int id;
    char action[100];
} Event;

// Global variables
Customer customers[MAX_CUSTOMERS];
int customer_count = 0;
Event events[MAX_EVENTS];
int event_count = 0;
int global_time = 0;

// Synchronization primitives
pthread_mutex_t bakery_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t sofa_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t oven_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t payment_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t event_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t time_mutex = PTHREAD_MUTEX_INITIALIZER;

sem_t bakery_capacity;  // Max 25 customers
sem_t sofa_seats;       // Max 4 customers on sofa
sem_t ovens_available;  // Max 4 ovens
sem_t cash_register;    // Only 1 cash register

// Queues for FIFO ordering
int sofa_queue[MAX_CUSTOMERS];
int sofa_front = 0, sofa_rear = 0;
int standing_queue[MAX_CUSTOMERS];
int standing_front = 0, standing_rear = 0;

// Chef availability tracking
int chef_available[MAX_CHEFS];
int chef_busy_until[MAX_CHEFS];

// Global time management
pthread_cond_t time_advance = PTHREAD_COND_INITIALIZER;

// Function to log events
void log_event(int timestamp, const char* type, int id, const char* action) {
    pthread_mutex_lock(&event_mutex);
    events[event_count].timestamp = timestamp;
    strcpy(events[event_count].type, type);
    events[event_count].id = id;
    strcpy(events[event_count].action, action);
    event_count++;
    pthread_mutex_unlock(&event_mutex);
}

// Function to get current time
int get_current_time() {
    pthread_mutex_lock(&time_mutex);
    int t = global_time;
    pthread_mutex_unlock(&time_mutex);
    return t;
}

// Function to wait until specific time
void wait_until(int target_time) {
    pthread_mutex_lock(&time_mutex);
    while (global_time < target_time) {
        pthread_cond_wait(&time_advance, &time_mutex);
    }
    pthread_mutex_unlock(&time_mutex);
}

// Find available chef
int find_available_chef() {
    for (int i = 0; i < MAX_CHEFS; i++) {
        if (chef_available[i]) {
            chef_available[i] = 0;
            return i;
        }
    }
    return -1;
}

// Customer thread function
void* customer_thread(void* arg) {
    Customer* cust = (Customer*)arg;
    char action_str[100];
    
    // Wait until arrival time
    wait_until(cust->arrival_time);
    
    // 1. Try to enter bakery
    sem_wait(&bakery_capacity);
    cust->enter_time = get_current_time();
    snprintf(action_str, sizeof(action_str), "enters");
    log_event(cust->enter_time, "Customer", cust->id, action_str);
    
    // 2. Wait to sit on sofa (takes 1 second from enter to sit)
    wait_until(cust->enter_time + 1);
    sem_wait(&sofa_seats);
    cust->sit_time = get_current_time();
    snprintf(action_str, sizeof(action_str), "sits");
    log_event(cust->sit_time, "Customer", cust->id, action_str);
    
    // 3. Request cake (takes 1 second from sit to request)
    wait_until(cust->sit_time + 1);
    cust->request_time = get_current_time();
    snprintf(action_str, sizeof(action_str), "requests cake");
    log_event(cust->request_time, "Customer", cust->id, action_str);
    
    // 4. Wait for an oven and chef (baking starts 1 second after request)
    sem_wait(&ovens_available);
    pthread_mutex_lock(&oven_mutex);
    int chef_id = find_available_chef();
    while (chef_id == -1) {
        pthread_mutex_unlock(&oven_mutex);
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 1000000;  // 1ms
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&oven_mutex);
        chef_id = find_available_chef();
    }
    cust->assigned_chef = chef_id;
    cust->bake_start_time = cust->request_time + 1;
    chef_busy_until[chef_id] = cust->bake_start_time + 2;
    pthread_mutex_unlock(&oven_mutex);
    
    wait_until(cust->bake_start_time);
    snprintf(action_str, sizeof(action_str), "bakes for Customer %d", cust->id);
    log_event(cust->bake_start_time, "Chef", chef_id + 1, action_str);
    
    // Wait for baking to complete (2 seconds)
    wait_until(cust->bake_start_time + 2);
    
    // Release oven and chef
    pthread_mutex_lock(&oven_mutex);
    chef_available[chef_id] = 1;
    pthread_mutex_unlock(&oven_mutex);
    sem_post(&ovens_available);
    
    // 5. Pay for cake (immediately after baking completes)
    wait_until(cust->bake_start_time + 2);
    cust->pay_time = get_current_time();
    snprintf(action_str, sizeof(action_str), "pays");
    log_event(cust->pay_time, "Customer", cust->id, action_str);
    
    // 6. Wait for cash register to be available, then chef accepts payment
    // Payment acceptance starts at least 1 second after customer pays
    wait_until(cust->pay_time + 1);
    sem_wait(&cash_register);  // Wait for exclusive access to cash register
    
    // Chef can now accept payment (takes 2 seconds)
    cust->payment_accepted_time = get_current_time();
    snprintf(action_str, sizeof(action_str), "accepts payment for Customer %d", cust->id);
    log_event(cust->payment_accepted_time, "Chef", cust->assigned_chef + 1, action_str);
    
    // Wait for payment processing to complete (2 seconds)
    wait_until(cust->payment_accepted_time + 2);
    sem_post(&cash_register);
    
    // 7. Leave bakery
    cust->leave_time = get_current_time();
    snprintf(action_str, sizeof(action_str), "leaves");
    log_event(cust->leave_time, "Customer", cust->id, action_str);
    
    // Release resources
    sem_post(&sofa_seats);
    sem_post(&bakery_capacity);
    
    return NULL;
}

// Time manager thread - advances global time
void* time_manager(void* arg) {
    int max_time = *(int*)arg;
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 10000000;  // 10ms
    
    for (int t = 0; t <= max_time + 100; t++) {
        pthread_mutex_lock(&time_mutex);
        global_time = t;
        pthread_cond_broadcast(&time_advance);
        pthread_mutex_unlock(&time_mutex);
        nanosleep(&ts, NULL);
    }
    
    return NULL;
}

// Compare function for sorting events
int compare_events(const void* a, const void* b) {
    Event* e1 = (Event*)a;
    Event* e2 = (Event*)b;
    if (e1->timestamp != e2->timestamp)
        return e1->timestamp - e2->timestamp;
    
    // If same timestamp, customers enter/sit/request before chefs bake
    // and customers pay before chefs accept payment
    if (strcmp(e1->type, "Customer") == 0 && strcmp(e2->type, "Chef") == 0) {
        if (strstr(e2->action, "bakes") != NULL && 
            (strstr(e1->action, "enters") != NULL || 
             strstr(e1->action, "sits") != NULL || 
             strstr(e1->action, "requests") != NULL)) {
            return -1;
        }
        if (strstr(e1->action, "pays") != NULL && strstr(e2->action, "accepts") != NULL) {
            return -1;
        }
    }
    if (strcmp(e1->type, "Chef") == 0 && strcmp(e2->type, "Customer") == 0) {
        if (strstr(e1->action, "bakes") != NULL && 
            (strstr(e2->action, "enters") != NULL || 
             strstr(e2->action, "sits") != NULL || 
             strstr(e2->action, "requests") != NULL)) {
            return 1;
        }
        if (strstr(e2->action, "pays") != NULL && strstr(e1->action, "accepts") != NULL) {
            return 1;
        }
    }
    
    return 0;
}

int main() {
    // Initialize semaphores
    sem_init(&bakery_capacity, 0, MAX_BAKERY);
    sem_init(&sofa_seats, 0, MAX_SOFA);
    sem_init(&ovens_available, 0, MAX_OVENS);
    sem_init(&cash_register, 0, 1);
    
    // Initialize chef availability
    for (int i = 0; i < MAX_CHEFS; i++) {
        chef_available[i] = 1;
        chef_busy_until[i] = 0;
    }
    
    // Read input
    char line[256];
    int max_arrival_time = 0;
    
    while (fgets(line, sizeof(line), stdin)) {
        // Check for EOF marker
        if (strstr(line, "<EOF>") || strstr(line, "EOF")) {
            break;
        }
        
        int timestamp, customer_id;
        if (sscanf(line, "%d Customer %d", &timestamp, &customer_id) == 2) {
            customers[customer_count].id = customer_id;
            customers[customer_count].arrival_time = timestamp;
            if (timestamp > max_arrival_time) {
                max_arrival_time = timestamp;
            }
            customer_count++;
        }
    }
    
    if (customer_count == 0) {
        return 0;
    }
    
    // Start time manager thread
    pthread_t time_mgr;
    pthread_create(&time_mgr, NULL, time_manager, &max_arrival_time);
    
    // Create customer threads
    for (int i = 0; i < customer_count; i++) {
        pthread_create(&customers[i].thread, NULL, customer_thread, &customers[i]);
    }
    
    // Wait for all customers to complete
    for (int i = 0; i < customer_count; i++) {
        pthread_join(customers[i].thread, NULL);
    }
    
    // Cancel time manager
    pthread_cancel(time_mgr);
    
    // Sort and print events
    qsort(events, event_count, sizeof(Event), compare_events);
    
    for (int i = 0; i < event_count; i++) {
        printf("%d %s %d %s\n", events[i].timestamp, events[i].type, 
               events[i].id, events[i].action);
    }
    
    // Cleanup
    sem_destroy(&bakery_capacity);
    sem_destroy(&sofa_seats);
    sem_destroy(&ovens_available);
    sem_destroy(&cash_register);
    
    return 0;
}

// ############## LLM Generated Code ends ##############
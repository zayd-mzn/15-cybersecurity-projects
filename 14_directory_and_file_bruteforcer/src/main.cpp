#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <curl/curl.h>
#include <curl/easy.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
using namespace std;

// ANSI escape codes for colored terminal output.
const char *GREEN = "\033[32m";
const char *CYAN = "\033[36m";
const char *RESET = "\033[0m";

vector<string> words;
atomic<size_t> nextIndex{0};
atomic<size_t> foundCount{0}; // number of 200/301 hits, for the summary
mutex outMutex; // global, protects cout

// libcurl hands us response data here; we accumulate it into a string
// instead of letting it print to stdout.
size_t write_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    string *response = static_cast<string *>(userdata);
    response->append(ptr, size * nmemb);
    return size * nmemb;
}

void print_banner() {
    cout << R"(
   ____  _      ____
  |  _ \(_)_ __| __ )
  | | | | | '__|  _ \
  | |_| | | |  | |_) |
  |____/|_|_|  |____/
    Mini Directory Buster
)";
}

void worker(const string &target) {
    // each thread gets its own curl handle

    CURL *curl = curl_easy_init();
    if (!curl) {
        return;
    }

    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);

    // timeout on curl calls of 3 seconds
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 3L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);

    size_t i;
    while ((i = nextIndex.fetch_add(1)) < words.size()) {
        string url = target + words[i];

        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());

        string response;
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);

        CURLcode result = curl_easy_perform(curl);
        if (result != CURLE_OK) {
            lock_guard<mutex> lk(outMutex);
            cerr << "curl failed on " << url << ": "
                 << curl_easy_strerror(result) << endl;
        } else {
            long http_code = 0;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
            if (http_code == 200) {
                foundCount.fetch_add(1);
                lock_guard<mutex> lk(outMutex);
                cout << GREEN << "[*] FOUND ! " << url
                     << " (Status 200 | Valid)" << RESET << "\n";
            } else if (http_code == 301) {
                foundCount.fetch_add(1);
                lock_guard<mutex> lk(outMutex);
                cout << CYAN << "[*] FOUND ! " << url
                     << " (Status 301 | Redirect)" << RESET << "\n";
            }
        }
    }

    curl_easy_cleanup(curl); // each thread cleans up its own handle
}

int main(int argc, char *argv[]) {
    print_banner();

    // Parse flags: -l <url> and -w <wordlist> are required,
    // -t <threads> is optional (default 10). Flags may appear in any order.
    string target;
    string wordlist;
    int numThreads = 10;

    for (int i = 1; i < argc; i++) {
        string arg = argv[i];
        if (arg == "-l" && i + 1 < argc) {
            target = argv[++i];
        } else if (arg == "-w" && i + 1 < argc) {
            wordlist = argv[++i];
        } else if (arg == "-t" && i + 1 < argc) {
            numThreads = atoi(argv[++i]);
        } else {
            cerr << "ERROR, Invalid format. "
                    "Usage: ./dirb -l url -w wordlist [-t threads]\n";
            return 1;
        }
    }

    if (target.empty() || wordlist.empty()) {
        cerr << "ERROR, missing required argument. "
                "Usage: ./dirb -l url -w wordlist [-t threads]\n";
        return 1;
    }

    if (numThreads < 1) {
        cerr << "ERROR, thread count must be at least 1\n";
        return 1;
    }

    ifstream wordlistFile(wordlist);
    if (!wordlistFile.is_open()) {
        cerr << "ERROR, could not find " << wordlist << "\n";
        return 1;
    }

    // Read every wordlist entry into the shared vector up front.
    string line;
    while (getline(wordlistFile, line)) {
        if (!line.empty()) {
            words.push_back(line);
        }
    }

    if (words.empty()) {
        cerr << "ERROR, wordlist is empty\n";
        return 1;
    }

    // libcurl's one-time global setup must happen once, before any thread.
    curl_global_init(CURL_GLOBAL_ALL);

    // Scan header.
    cout << "\n========================================\n";
    cout << " Target   : " << target << "\n";
    cout << " Wordlist : " << wordlist << " (" << words.size() << " entries)\n";
    cout << " Threads  : " << numThreads << "\n";
    cout << "========================================\n\n";

    // Start the clock right before the work begins.
    auto start = chrono::steady_clock::now();

    // Launch a pool of workers that all pull from the shared word queue.
    vector<thread> pool;
    for (int t = 0; t < numThreads; ++t) {
        pool.emplace_back(worker, target);
    }

    // Wait for every worker to finish before exiting.
    for (auto &th : pool) {
        th.join();
    }

    // Stop the clock once all workers are done.
    auto end = chrono::steady_clock::now();
    double elapsed = chrono::duration<double>(end - start).count();

    curl_global_cleanup();

    // Scan summary.
    cout << "\n========================================\n";
    cout << " Scan complete\n";
    cout << " Requests : " << words.size() << "\n";
    cout << " Found    : " << foundCount.load() << "\n";
    cout << " Elapsed  : " << fixed << setprecision(2) << elapsed << "s\n";
    cout << "========================================\n";

    return 0;
}

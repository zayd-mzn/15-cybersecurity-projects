import argparse
import sys
import dns.resolver
import dns.exception


def resolve_dns(domain, record_type="A", server=None):
    # returns (list of answers, error flag)
    resolver = dns.resolver.Resolver()
    if server:
        resolver.nameservers = [server]
    try:
        answers = resolver.resolve(domain, record_type)
        return [r.to_text() for r in answers], False
    except dns.resolver.NXDOMAIN:
        return [f"{domain} does not exist"], True
    except dns.resolver.NoAnswer:
        return [f"No answer for {domain} ({record_type})"], True
    except dns.resolver.Timeout:
        return [f"Query timed out for {domain}"], True
    except dns.exception.DNSException as e:
        return [f"DNS error: {e}"], True


def main():
    parser = argparse.ArgumentParser(description="Simple DNS lookup CLI tool")
    parser.add_argument("domains", nargs="+", help="Domains to query")
    parser.add_argument("-t", "--type", default="A", help="Record type : A, AAAA, MX, NS, TXT, CNAME")
    parser.add_argument("-s", "--server", help="DNS server IP to query")
    args = parser.parse_args()

    any_error = False
    record_type = args.type.upper()
    for domain in args.domains:
        results, has_error = resolve_dns(domain, record_type, args.server)
        
        if has_error:
            any_error = True

        print(f"{domain} ({record_type}) : ")
        for record in results:
            print(f"{record}")
        print()

    sys.exit(1 if any_error else 0)

if __name__ == "__main__":
    main()

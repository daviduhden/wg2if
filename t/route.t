# See LICENSE in the project root.
use strict;
use warnings;
use FindBin;
use Test::More;

require "$FindBin::Bin/../wg2if.pl";

my $line = "gateway: 192.0.2.1\n";
for my $status ( 0, 1, 127 ) {
    open my $fh, '-|', $^X, '-e', 'print $ARGV[0]; exit $ARGV[1]',
      $line, $status or die "pipe: $!";
    is( read_route_output($fh), $status ? '' : $line,
        "gateway from child exiting $status" );
}
done_testing();

use strict;
use warnings;
use Test::More;
use Crypt::Gost28147;

# Optional KAT file loader. If not present, skip gracefully.

my $file = 't/vectors/gost28147_cryptopro_ecb.txt';
unless (-e $file) {
  plan skip_all => 'Optional KAT vectors not present (put under t/vectors/)';
}

open my $fh, '<', $file or plan skip_all => 'Cannot open KAT file';
my @cases;
while (my $line = <$fh>) {
  chomp $line;
  next if $line =~ /^\s*#/ || $line =~ /^\s*$/;
  my ($key_hex,$pt_hex,$ct_hex,$sbox) = split /\s+/, $line;
  push @cases, [$key_hex,$pt_hex,$ct_hex, ($sbox||'cryptopro')];
}
close $fh;

if (!@cases) {
  plan skip_all => 'No KAT cases present';
} else {
  plan tests => scalar(@cases);
}

for my $c (@cases) {
  my ($k, $p, $c_exp, $sbox) = @$c;
  my $g = Crypt::Gost28147->new(key=>pack('H*',$k), sbox=>$sbox);
  my $ct = $g->encrypt(pack('H*',$p), { mode=>'ecb' });
  is(unpack('H*',$ct), lc $c_exp, "KAT ECB $sbox");
}


